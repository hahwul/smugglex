# Shared plumbing for the lab programs (`validate.cr` and `bench.cr`): a
# bounded-wait socket reader, the HTTP/1.1 framing rules the mocks disagree on,
# and a runner that turns one smugglex invocation into either a list of checks
# or a reason why the scan cannot be trusted.
#
# Two rules hold everywhere in this file:
#
# * Every wait has a limit. A mock or a scanner that hangs ends as an ERROR row.
# * "Not vulnerable" is only believed when the target was really scanned. An
#   unreachable target also produces zero findings, so it must never look clean.

require "socket"
require "json"
require "process"

module Lab
  HOST      = "127.0.0.1"
  REPO_ROOT = File.expand_path("..", __DIR__)

  # Longest silence tolerated on any mock connection.
  IDLE_LIMIT = 30.seconds

  # The binary under test: `SMUGGLEX=/path/to/smugglex`, or the release build.
  def self.smugglex_path : String
    if path = ENV["SMUGGLEX"]?.presence
      File.expand_path(path)
    else
      File.join(REPO_ROOT, "target", "release", "smugglex")
    end
  end

  # Prints why the binary cannot be run and returns false, or returns true.
  def self.smugglex_ready? : Bool
    path = smugglex_path
    return true if File.file?(path) && File::Info.executable?(path)
    STDERR.puts "smugglex binary not found or not executable: #{path}"
    STDERR.puts "Run `cargo build --release`, or set SMUGGLEX=/path/to/smugglex"
    false
  end

  # Picks the entries named on the command line, or all of them. Exits with a
  # usage error on an unknown name, so a typo cannot pass by running nothing.
  def self.select_named(all : Array(T), names : Array(String), & : T -> String) : Array(T) forall T
    return all if names.empty?
    known = all.map { |entry| yield entry }
    unknown = names - known
    unless unknown.empty?
      STDERR.puts "unknown name(s): #{unknown.join(", ")}\nknown: #{known.join(", ")}"
      exit 2
    end
    all.select { |entry| names.includes?(yield entry) }
  end

  # ------------------------------ HTTP framing -------------------------------

  class MalformedChunk < Exception
  end

  # Which `Transfer-Encoding` spellings a hop honours. Everything else falls
  # back to Content-Length, which is where two hops start to disagree.
  enum ChunkedRule
    Never            # ignores Transfer-Encoding altogether
    Strict           # only `Transfer-Encoding: chunked`
    SpaceBeforeColon # also accepts `Transfer-Encoding : chunked`

    def match?(head : String) : Bool
      return false if never?
      Lab.header_lines(head).any? do |line|
        name, colon, value = line.partition(':')
        next false if colon.empty? || value.strip(" \t").downcase != "chunked"
        name = name.rstrip(" \t") if space_before_colon?
        name.downcase == "transfer-encoding"
      end
    end
  end

  # Maps each byte to the code point of the same value. Payloads carry raw bytes
  # above 0x7F, which are not valid UTF-8 and would upset String methods.
  def self.latin1(bytes : Bytes) : String
    String.build(bytes.size) { |str| bytes.each { |byte| str << byte.unsafe_chr } }
  end

  # Header lines split on CRLF only: a bare CR or LF stays inside its line, as
  # it does for a strict parser.
  def self.header_lines(head : String) : Array(String)
    head.split("\r\n").skip(1)
  end

  # First well-formed Content-Length, or nil.
  def self.content_length(head : String) : Int32?
    header_lines(head).each do |line|
      name, _, value = line.partition(':')
      next unless name.downcase == "content-length"
      value = value.strip(" \t")
      next unless !value.empty? && value.each_char.all?(&.ascii_number?)
      return value.to_i?
    end
    nil
  end

  def self.request_method(head : String) : String
    head.partition(' ').first
  end

  def self.http_response(body : String, status : String = "200 OK", connection : String = "close", server : String = "test") : Bytes
    ("HTTP/1.1 #{status}\r\n" \
     "Content-Length: #{body.bytesize}\r\n" \
     "Content-Type: text/html\r\n" \
     "Server: #{server}\r\n" \
     "Connection: #{connection}\r\n\r\n" + body).to_slice
  end

  # Buffered reader whose every read is bounded. `within` puts a deadline on a
  # whole message; outside of it the per-read IDLE_LIMIT applies.
  class Reader
    getter buffer : Bytes = Bytes.empty
    @deadline : Time::Instant? = nil

    # `socket` is the TCP socket that carries `io` (they differ under TLS). An
    # in-memory `io` needs none.
    def initialize(@io : IO, @socket : TCPSocket? = nil)
      @chunk = Bytes.new(65_536)
    end

    # Raises `IO::TimeoutError` when the block needs input past the limit.
    def within(limit : Time::Span, &)
      @deadline = Time.instant + limit
      begin
        yield
      ensure
        @deadline = nil
      end
    end

    # Bytes up to and including `mark`.
    def until(mark : String) : Bytes
      needle = mark.to_slice
      from = 0
      loop do
        if index = find(needle, from)
          return take(index + needle.size)
        end
        from = Math.max(0, @buffer.size - needle.size + 1)
        fill
      end
    end

    # Next request head. Blank lines in front of it are skipped (RFC 9112
    # section 2.2).
    def head : Bytes
      while @buffer.size < 2 || @buffer[0, 2] == "\r\n".to_slice
        @buffer.size < 2 ? fill : take(2)
      end
      self.until("\r\n\r\n")
    end

    def take(count : Int32) : Bytes
      while @buffer.size < count
        fill
      end
      taken = @buffer[0, count]
      @buffer = @buffer + count
      taken
    end

    # One chunked body including its terminator, as raw bytes. Raises
    # `IO::EOFError` or `IO::TimeoutError` when the terminator never comes.
    def take_chunked : Bytes
      raw = IO::Memory.new
      loop do
        line = self.until("\r\n")
        raw.write(line)
        size = Lab.latin1(line).partition(';').first.strip.to_i?(16)
        raise MalformedChunk.new if size.nil? || size < 0
        if size == 0
          loop do
            trailer = self.until("\r\n")
            raw.write(trailer)
            return raw.to_slice if trailer.size == 2
          end
        end
        raw.write(take(size + 2))
      end
    end

    # The body that follows `head` for a hop that applies `rule`.
    def take_body(head : String, rule : ChunkedRule) : Bytes
      rule.match?(head) ? take_chunked : take(Lab.content_length(head) || 0)
    end

    # Hold the connection without answering until the peer leaves.
    def stall(limit : Time::Span = IDLE_LIMIT) : Nil
      within(limit) { loop { fill } }
    rescue IO::Error
    end

    private def fill : Nil
      if socket = @socket
        left = (deadline = @deadline) ? deadline - Time.instant : IDLE_LIMIT
        raise IO::TimeoutError.new("deadline passed") unless left.positive?
        socket.read_timeout = left
      end
      count = @io.read(@chunk)
      raise IO::EOFError.new if count == 0
      @buffer = @buffer + @chunk[0, count]
    end

    private def find(needle : Bytes, from : Int32) : Int32?
      (from..@buffer.size - needle.size).each do |index|
        return index if @buffer[index, needle.size] == needle
      end
      nil
    end
  end

  # Closes a connection whose peer has already left. The reset (linger 0) frees
  # the peer's port at once; otherwise each scan parks hundreds of them in
  # TIME_WAIT and parallel scans run the machine out of local ports.
  #
  # It also discards data in flight, so after sending something use `hang_up`.
  def self.release(socket : TCPSocket) : Nil
    socket.linger = 0 rescue nil # fails on a connection that is already reset
    socket.close rescue nil
  end

  # Ends a connection from our side: signals the end, lets the peer read what was
  # sent and leave first, then releases it.
  def self.hang_up(socket : TCPSocket) : Nil
    socket.close_write
    Reader.new(socket, socket).stall(2.seconds)
  rescue IO::Error
  ensure
    release(socket)
  end

  # ---------------------------- local port watch -----------------------------

  # Notices when the machine runs out of local TCP ports. smugglex drops a probe
  # it cannot connect, so a scan that overlaps a shortage may have tested
  # nothing and its "clean" verdict is worthless.
  module PortWatch
    INTERVAL = 200.milliseconds
    @@server : TCPServer?
    @@failures = 0
    @@last_error = ""

    class_getter failures, last_error

    def self.report_failure(error : Exception) : Nil
      @@failures += 1
      @@last_error = error.message || error.class.name
    end

    # Waits up to `limit` for ports to be available, then keeps sampling in the
    # background. Returns false when none became available in time.
    def self.start(limit : Time::Span = 20.seconds) : Bool
      server = @@server = TCPServer.new(HOST, 0)
      spawn do
        while client = server.accept?
          # Let the client leave first, or it may see our reset while connecting.
          Reader.new(client, client).stall(2.seconds)
          Lab.release(client)
        end
      end
      give_up = Time.instant + limit
      until connects?
        return false if Time.instant > give_up
        sleep INTERVAL
      end
      spawn do
        loop do
          sleep INTERVAL
          connects?
        end
      end
      true
    end

    private def self.connects? : Bool
      port = @@server.not_nil!.local_address.port
      Lab.release(TCPSocket.new(HOST, port, connect_timeout: 2.seconds))
      true
    rescue ex : IO::Error
      report_failure(ex)
      false
    end
  end

  # ----------------------------- running smugglex ----------------------------

  # Outcome of one smugglex run. When `error` is set the run proves nothing
  # about the target and the caller must report ERROR, whatever it expected.
  record Scan, checks : Array(JSON::Any), error : String?, seconds : Float64 do
    # Findings only.
    def vulnerable : Array(JSON::Any)
      checks.select { |check| check["vulnerable"]?.try(&.as_bool?) == true }
    end

    def vulnerable_types : Array(String)
      vulnerable.map { |check| Lab.check_type(check) }
    end
  end

  def self.check_type(check : JSON::Any) : String
    check["check_type"]?.try(&.as_s?) || "?"
  end

  def self.strings(check : JSON::Any, key : String) : Array(String)
    (check[key]?.try(&.as_a?) || [] of JSON::Any).map(&.to_s)
  end

  # Scans that are still running, so that no exit path leaves one behind.
  RUNNING = [] of Process
  at_exit { RUNNING.each { |process| process.terminate(graceful: false) rescue nil } }

  # Runs `smugglex <args>` for at most `limit`. `required` names the checks that
  # must appear in the report; `contacted` tells whether the mock ever saw a
  # connection.
  def self.scan(args : Array(String), limit : Time::Span, required : Array(String), contacted : -> Bool) : Scan
    failures_before = PortWatch.failures
    started = Time.instant
    stdout = IO::Memory.new
    stderr = IO::Memory.new
    process = Process.new(smugglex_path, args, output: stdout, error: stderr)
    RUNNING << process
    finished = Channel(Process::Status).new(1)
    spawn { finished.send(process.wait) }

    status = nil
    select
    when status = finished.receive
    when timeout(limit)
      process.terminate(graceful: false) rescue nil
      # Bounded too: a grandchild holding the pipes open would keep `wait` busy.
      select
      when finished.receive
      when timeout(5.seconds)
      end
    end
    RUNNING.delete(process)
    seconds = started.elapsed.total_seconds

    if status.nil?
      return Scan.new([] of JSON::Any, "still running after the #{limit.total_seconds.to_i}s cap", seconds)
    end

    checks, error = parse_report(stdout.to_s)
    error ||= distrust(checks, required, status)
    error ||= "the target was never contacted" unless contacted.call
    if PortWatch.failures > failures_before
      error ||= "local connections failed during the scan: #{PortWatch.last_error}"
    end
    if error && checks.empty? && (hint = stderr.to_s.lines.first?.presence)
      error = "#{error} (stderr: #{hint})"
    end
    Scan.new(checks, error, seconds)
  rescue ex : IO::Error
    Scan.new([] of JSON::Any, "cannot run smugglex: #{ex.message}", 0.0)
  end

  # Every check of the report, plus the first batch- or target-level error.
  private def self.parse_report(stdout : String) : {Array(JSON::Any), String?}
    checks = [] of JSON::Any
    report = JSON.parse(stdout)
    results = report["results"]?.try(&.as_a?) || [] of JSON::Any
    results.each { |result| checks.concat(result["checks"]?.try(&.as_a?) || [] of JSON::Any) }
    message = ([report] + results).compact_map { |node| node["error"]?.try(&.as_s?) }.first?
    return {checks, "smugglex reported an error: #{message}"} if message
    {checks, results.empty? ? "the report contains no target" : nil}
  rescue JSON::ParseException | TypeCastError
    {[] of JSON::Any, "no usable JSON report: #{stdout.lines.first?.try(&.[0, 80]).inspect}"}
  end

  # Why a report that parsed must still not be believed, or nil.
  private def self.distrust(checks : Array(JSON::Any), required : Array(String), status : Process::Status) : String?
    checks.each do |check|
      strings(check, "diagnostics").each do |note|
        if note.starts_with?("check_failed") || note.ends_with?("_baseline_no_response")
          return "#{check_type(check)} did not run: #{note}"
        end
      end
    end
    missing = required - checks.map { |check| check_type(check) }
    return "checks missing from the report: #{missing.join(", ")}" unless missing.empty?

    # The exit code is part of the contract: 1 with a finding, 2 for a scan that
    # the target blocked, 0 otherwise.
    found = checks.any? { |check| check["vulnerable"]?.try(&.as_bool?) == true }
    blocked = checks.any? { |check| strings(check, "diagnostics").includes?("blocked_or_rate_limited") }
    expected = found ? 1 : blocked ? 2 : 0
    unless status.normal_exit? && status.exit_code == expected
      return "exit status #{status} contradicts a report that calls for #{expected}"
    end
    nil
  end
end
