# Regression bench: runs the default smugglex checks against 26 local targets
# and asserts three things per target: which check types are reported, which must
# not be, and how many connections the scan may open.
#
# Unlike validate.cr, whose handlers script a response per request, most targets
# here are real servers: they parse and frame every request themselves, and the
# vulnerable ones are two-tier chains sharing one pooled upstream connection.
#
# Run from the repository root:
#     crystal run lab/bench.cr                      # every target
#     crystal run lab/bench.cr -- plain clte        # only these
#     SMUGGLEX=/path/to/smugglex crystal run lab/bench.cr
#
# Exit status: 0 all targets as expected, 1 at least one FAIL, 2 at least one
# ERROR (a target could not be measured, so the run proves nothing about it).

require "openssl"
require "file_utils"
require "./support"

# ------------------------------- tuning knobs --------------------------------

# Request budgets: the most connections one scan may open. smugglex sends one
# request per connection, so this is also the request count. `cl-0` and `0-cl`
# send two.
MAX_CONNS_CLEAN     = 110 # nothing to find, or a ban the scan has to notice
MAX_CONNS_CHAIN     =  70 # a finding, which spares the later checks most probes
MAX_CONNS_STALL     =  40 # a WAF that stalls on a header, learned once per scan
MAX_CONNS_H2        =  10 # one of the HTTP/2 checks alone, over TLS
MAX_CONNS_PARSE     =  25 # `parser-discrepancy` alone, nothing to find
MAX_CONNS_SPLIT     =  35 # `parser-discrepancy` alone, a finding it has to confirm
MAX_CONNS_CL0       =  10 # `cl-0` alone with a finding
MAX_CONNS_CL0_CLEAN =   6 # `cl-0` alone: the baseline and one connection per case
MAX_CONNS_ZERO_CL   =  12 # `0-cl` alone with a finding
MAX_CONNS_0CL_CLEAN =   6 # `0-cl` alone: the baseline and one connection per case

# smugglex `--timeout`. The mocks answer 408/504 after 2 s, just below it.
SCAN_TIMEOUT = 3

# Hard cap per target, and for the whole bench should the harness itself hang.
TARGET_CAP = 90.seconds
BENCH_CAP  = 120.seconds

UPSTREAM_LIMIT = 2.seconds # chain front-end waiting for its back-end -> 504
BODY_LIMIT     = 2.seconds # server waiting for a request body -> 408

# ----------------------------------- mocks -----------------------------------

# What a target observed. Owned by one mock, never shared.
class Stats
  property connections = 0
  property body_bytes = 0_i64
  getter requests = Set(String).new

  # Notes one request per connection (per stream for HTTP/2), as far as it had
  # arrived when its head was complete. `requests` keeps the distinct ones.
  def record(request : String)
    requests << request
  end
end

abstract class Mock
  getter stats = Stats.new
  getter port = 0

  # Binds an ephemeral port and serves it in the background until the process
  # exits.
  def start : Nil
    @port = listen do |socket|
      stats.connections += 1
      serve(socket)
    end
  end

  # Handles one connection. Returning ends it.
  private abstract def serve(socket : TCPSocket)

  private def listen(&handler : TCPSocket ->) : Int32
    server = TCPServer.new(Lab::HOST, 0)
    spawn do
      while socket = server.accept?
        attend(socket, handler)
      end
    end
    server.local_address.port
  end

  private def attend(socket : TCPSocket, handler : TCPSocket ->)
    spawn do
      begin
        handler.call(socket)
      rescue Lab::MalformedChunk
        # A server drops the connection when it cannot parse the body.
      end
      Lab.hang_up(socket)
    rescue IO::Error | OpenSSL::SSL::Error
      # The peer left.
    ensure
      Lab.release(socket)
    end
  end

  private def reply(socket : TCPSocket, status : String, body : String)
    stats.body_bytes += body.bytesize
    socket.write(Lab.http_response(body, status, "keep-alive"))
    socket.flush
  end

  private def closes?(head : String) : Bool
    head.includes?("onnection: close")
  end
end

PAGE = "x" * 1000

# What the application behind every HTTP/1.1 target answers.
def application(head : String, page : String = PAGE) : {String, String}
  case Lab.request_method(head)
  when "GET", "POST" then {"200 OK", page}
  else                    {"405 Method Not Allowed", "no"}
  end
end

# One origin server. It frames requests by a single rule, so there is no second
# hop to disagree with and nothing to smuggle.
class Origin < Mock
  def initialize(@rule : Lab::ChunkedRule = :strict, @page : String = PAGE, @delay : Time::Span = 0.seconds)
  end

  private def serve(socket : TCPSocket)
    reader = Lab::Reader.new(socket, socket)
    first = true
    loop do
      head = Lab.latin1(reader.head)
      stats.record(head + Lab.latin1(reader.buffer)) if first
      first = false
      sleep @delay if @delay.positive?
      return if intercept(socket, reader, head)
      begin
        reader.within(BODY_LIMIT) { take_body(reader, head) }
      rescue IO::TimeoutError
        return reply(socket, "408 Request Timeout", "t")
      end
      reply(socket, *application(head, @page))
      return if closes?(head)
    end
  end

  private def take_body(reader : Lab::Reader, head : String)
    reader.take_body(head, @rule)
  end

  # Hook for a middlebox in front of the server. Returns true when it dealt with
  # the request, which also ends the connection.
  private def intercept(socket : TCPSocket, reader : Lab::Reader, head : String) : Bool
    false
  end

  # Both framing headers in one request: what a WAF looks for.
  private def ambiguous?(head : String) : Bool
    head = head.downcase
    head.includes?("ransfer") && head.includes?("ontent-")
  end
end

# Blocks the client for good after a number of ambiguous requests.
class BanningWaf < Origin
  AMBIGUOUS_LIMIT = 60
  @ambiguous = 0

  private def intercept(socket, reader, head) : Bool
    @ambiguous += 1 if ambiguous?(head)
    return false if @ambiguous <= AMBIGUOUS_LIMIT
    reply(socket, "403 Forbidden", "blocked")
    true
  end
end

# Leaves every request that carries both framing headers without an answer.
class TarpitWaf < Origin
  private def intercept(socket, reader, head) : Bool
    return false unless ambiguous?(head) && head.downcase.includes?("hunked")
    reader.stall
    true
  end
end

# The part of HTTP/2 the mocks speak.
module Http2
  PREFACE_SIZE =   24
  DATA         = 0_u8
  HEADERS      = 1_u8
  SETTINGS     = 4_u8
  END_STREAM   = 1_u8
  END_HEADERS  = 4_u8

  STATUS_200 = Bytes[0x88]                         # indexed `:status 200`
  STATUS_504 = Bytes[0x48, 0x03, 0x35, 0x30, 0x34] # literal `:status 504`

  # Next frame as type, flags, stream and payload.
  private def read_frame(reader : Lab::Reader) : {UInt8, UInt8, UInt32, Bytes}
    header = reader.take(9)
    size = header[0].to_i32 << 16 | header[1].to_i32 << 8 | header[2]
    id = IO::ByteFormat::BigEndian.decode(UInt32, header[5, 4])
    {header[3], header[4], id, reader.take(size)}
  end

  private def send_frame(stream : IO, type : UInt8, flags : UInt8, id : UInt32, payload : Bytes)
    size = payload.size
    stream.write(Bytes[(size >> 16) & 0xff, (size >> 8) & 0xff, size & 0xff, type, flags])
    stream.write_bytes(id, IO::ByteFormat::BigEndian)
    stream.write(payload)
    stream.flush
  end
end

# The cleartext upgrade to HTTP/2 (RFC 7540 section 3.2).
module H2cUpgrade
  include Http2

  private def h2c_upgrade?(head : String) : Bool
    head.matches?(/^upgrade:[ \t]*h2c[ \t]*\r$/im)
  end

  private def switch_protocols(socket : TCPSocket)
    socket << "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n"
    socket.flush
  end

  # Goes on in HTTP/2 after the upgrade: answers the upgraded request on stream
  # 1 and every further one, until the client leaves.
  private def speak_h2c(socket : TCPSocket, reader : Lab::Reader, server : String)
    switch_protocols(socket)
    send_frame(socket, SETTINGS, 0_u8, 0_u32, Bytes.empty)
    answer(socket, 1_u32, server)
    reader.take(PREFACE_SIZE)
    loop do
      type, _, id, _ = read_frame(reader)
      answer(socket, id, server) if type == HEADERS
    end
  end

  private def answer(socket : TCPSocket, id : UInt32, server : String)
    fields = IO::Memory.new
    fields.write(STATUS_200)
    fields.write_byte(0x0f_u8) # literal without indexing, static name 54 (server)
    fields.write_byte(0x27_u8)
    fields.write_byte(server.bytesize.to_u8)
    fields << server
    send_frame(socket, HEADERS, END_HEADERS, id, fields.to_slice)
    send_frame(socket, DATA, END_STREAM, id, PAGE.to_slice)
    stats.body_bytes += PAGE.bytesize
  end
end

# A single server that supports h2c itself. Nothing is bypassed by using it.
class H2cOrigin < Origin
  include H2cUpgrade

  private def intercept(socket, reader, head) : Bool
    return false unless h2c_upgrade?(head)
    speak_h2c(socket, reader, server: "test") # as in `Lab.http_response`
    true
  end
end

# Announces the switch to h2c, then never says another word.
class H2cSilence < Origin
  include H2cUpgrade

  private def intercept(socket, reader, head) : Bool
    return false unless h2c_upgrade?(head)
    switch_protocols(socket)
    reader.stall
    true
  end
end

# Copies bytes between two connections until one of them ends.
module Relay
  private def relay(client : IO, socket : TCPSocket, upstream : TCPSocket)
    [socket, upstream].each { |side| side.read_timeout = Lab::IDLE_LIMIT }
    spawn do
      IO.copy(upstream, client)
      socket.close_write
    rescue IO::Error | OpenSSL::SSL::Error
      # One side left.
    end
    IO.copy(client, upstream)
  ensure
    Lab.release(upstream)
  end

  private def connect_to(port : Int32) : TCPSocket
    TCPSocket.new(Lab::HOST, port, connect_timeout: UPSTREAM_LIMIT)
  rescue ex : Socket::Error
    Lab::PortWatch.report_failure(ex)
    raise ex
  end
end

# A front-end that forwards `Upgrade: h2c` to a back-end which accepts it, and
# relays blindly from then on. It answers everything else itself.
class H2cFront < Origin
  include H2cUpgrade
  include Relay

  @back_port = 0

  def start : Nil
    @back_port = listen { |socket| back_end(socket) }
    super
  end

  private def back_end(socket : TCPSocket)
    reader = Lab::Reader.new(socket, socket)
    reader.until("\r\n\r\n")
    speak_h2c(socket, reader, server: "app")
  end

  private def intercept(socket, reader, head) : Bool
    return false unless h2c_upgrade?(head)
    upstream = connect_to(@back_port)
    upstream << head
    upstream.write(reader.buffer)
    relay(socket, socket, upstream)
    true
  end
end

# Terminates TLS in front of another mock, whose observations count.
class TlsFront < Mock
  include Relay

  def initialize(@tls : OpenSSL::SSL::Context::Server, @inner : Mock)
  end

  def stats : Stats
    @inner.stats
  end

  def start : Nil
    @inner.start
    @port = listen { |socket| serve(socket) }
  end

  private def serve(socket : TCPSocket)
    client = OpenSSL::SSL::Socket::Server.new(socket, @tls, sync_close: false)
    client.sync = true
    relay(client, socket, connect_to(@inner.port))
  end
end

# A proxy and a back-end that share one persistent upstream connection. Where
# their framing rules differ, bytes of one request end up in the next.
class Chain < Mock
  @upstream : TCPSocket?
  @replies : Lab::Reader?
  @back_port = 0

  def initialize(@front : Lab::ChunkedRule, @back : Lab::ChunkedRule, @back_limit : Time::Span = Lab::IDLE_LIMIT)
    @lock = Mutex.new
  end

  def start : Nil
    @back_port = listen { |socket| back_end(socket) }
    super
  end

  private def serve(socket : TCPSocket)
    reader = Lab::Reader.new(socket, socket)
    first = true
    loop do
      head = Lab.latin1(raw_head = reader.head)
      stats.record(head + Lab.latin1(reader.buffer)) if first
      first = false
      begin
        body = reader.within(BODY_LIMIT) { reader.take_body(head, @front) }
      rescue IO::TimeoutError
        return reply(socket, "408 Request Timeout", "t")
      end
      status, page = forward(without_close(raw_head) + body)
      reply(socket, status, page)
      return if closes?(head)
    end
  end

  # `Connection` is hop-by-hop: forwarding `close` would end the pooled
  # connection. Works on bytes to keep the obfuscated headers intact.
  private def without_close(head : Bytes) : Bytes
    line = "Connection: close\r\n".to_slice
    (0..head.size - line.size).each do |index|
      return head[0, index] + (head + (index + line.size)) if head[index, line.size] == line
    end
    head
  end

  private def forward(request : Bytes) : {String, String}
    @lock.synchronize do
      2.times do # a pooled connection may have died since its last use
        begin
          upstream, replies = connect
          return replies.within(UPSTREAM_LIMIT) do
            upstream.write(request)
            upstream.flush
            head = Lab.latin1(replies.until("\r\n\r\n"))
            page = String.new(replies.take(Lab.content_length(head) || 0))
            {head.lines.first.partition(' ').last, page}
          end
        rescue IO::TimeoutError
          disconnect
          return {"504 Gateway Timeout", "upstream"}
        rescue IO::Error
          disconnect
        end
      end
      {"502 Bad Gateway", "bad"}
    end
  end

  private def connect : {TCPSocket, Lab::Reader}
    if (upstream = @upstream) && (replies = @replies)
      return {upstream, replies}
    end
    upstream = begin
      TCPSocket.new(Lab::HOST, @back_port, connect_timeout: UPSTREAM_LIMIT)
    rescue ex : Socket::Error
      Lab::PortWatch.report_failure(ex) # a 502 caused by the machine, not the chain
      raise ex
    end
    # Surplus responses stay in this reader and answer the next request.
    replies = Lab::Reader.new(upstream, upstream)
    @upstream, @replies = upstream, replies
    {upstream, replies}
  end

  private def disconnect
    @upstream.try { |socket| Lab.release(socket) }
    @upstream = @replies = nil
  end

  private def take_back_body(reader : Lab::Reader, head : String)
    reader.take_body(head, @back)
  end

  private def back_end(socket : TCPSocket)
    reader = Lab::Reader.new(socket, socket)
    loop do
      head = Lab.latin1(reader.head)
      begin
        reader.within(@back_limit) { take_back_body(reader, head) }
      rescue IO::TimeoutError
        socket.write(Lab.http_response("bad", "400 Bad Request", "close"))
        return
      end
      status, page = application(head)
      socket.write(Lab.http_response(page, status, "keep-alive"))
      socket.flush
    end
  end
end

# How a hop reads a header with whitespace before its colon.
enum SpacedName
  Visible  # as if the whitespace were not there
  Hidden   # as an unknown header, which it passes on
  Rejected # as an error
end

# A server that insists on one valid Host and valid lengths. With `upstream` it
# is a proxy that passes on, byte for byte, what it has no objection to.
class HeaderHop < Mock
  def initialize(@name : String, @spaced : SpacedName, @upstream : HeaderHop? = nil)
  end

  def start : Nil
    @upstream.try(&.start)
    super
  end

  # The scanner declares no body, so a request ends with its head.
  private def serve(socket : TCPSocket)
    raw_head = Lab::Reader.new(socket, socket).until("\r\n\r\n")
    head = Lab.latin1(raw_head)
    stats.record(head)
    if !acceptable?(head)
      answer(socket, "400 Bad Request", "bad")
    elsif upstream = @upstream
      forward(socket, raw_head, upstream.port)
    else
      answer(socket, *application(head))
    end
  end

  private def answer(socket : TCPSocket, status : String, body : String)
    stats.body_bytes += body.bytesize
    socket.write(Lab.http_response(body, status, server: @name))
  end

  private def forward(socket : TCPSocket, raw_head : Bytes, port : Int32)
    upstream = TCPSocket.new(Lab::HOST, port, connect_timeout: UPSTREAM_LIMIT)
    begin
      upstream.write(raw_head)
      replies = Lab::Reader.new(upstream, upstream)
      head = replies.until("\r\n\r\n")
      body = replies.take(Lab.content_length(Lab.latin1(head)) || 0)
      stats.body_bytes += body.size
      socket.write(head + body)
    ensure
      Lab.release(upstream)
    end
  rescue ex : Socket::ConnectError
    Lab::PortWatch.report_failure(ex)
    raise ex
  end

  private def acceptable?(head : String) : Bool
    fields = read_fields(head)
    return false if fields.nil?
    hosts = fields.select { |name, _| name == "host" }
    lengths = fields.select { |name, _| name == "content-length" }
    hosts.size == 1 && hosts[0][1].matches?(/\A[\w.:-]+\z/) &&
      lengths.all? { |_, value| value.matches?(/\A\d+\z/) }
  end

  # Names and values as this hop reads them, or nil if it rejects the request.
  private def read_fields(head : String) : Array({String, String})?
    fields = [] of {String, String}
    Lab.header_lines(head).each do |line|
      if line.starts_with?(' ') && (previous = fields.pop?) # obs-fold
        fields << {previous[0], "#{previous[1]} #{line.strip}".strip}
        next
      end
      name, colon, value = line.partition(':')
      next if colon.empty?
      if name.ends_with?(' ') || name.ends_with?('\t')
        return nil if @spaced.rejected?
        name = name.rstrip if @spaced.visible?
      end
      fields << {name.downcase, value.strip}
    end
    fields
  end
end

# CL.0: the back-end takes every request for one without a body.
class BodilessChain < Chain
  def initialize
    super(front: :strict, back: :strict)
  end

  private def take_back_body(reader : Lab::Reader, head : String)
  end
end

# 0.CL: only the back-end knows `Content-Length : N`. It answers before it reads
# the body, which then comes out of the next request.
class EarlyChain < Chain
  def initialize
    super(front: :strict, back: :strict)
  end

  private def back_end(socket : TCPSocket)
    reader = Lab::Reader.new(socket, socket)
    loop do
      head = Lab.latin1(reader.head)
      reply(socket, *application(head))
      reader.take(Lab.content_length(head.gsub(" :", ":")) || 0)
    end
  end
end

# A single server that ignores bodies like the back-end of `BodilessChain`. It has
# no upstream connection to share, so only the client's own is out of step.
class BodilessOrigin < Origin
  private def take_body(reader : Lab::Reader, head : String)
  end
end

# TLS HTTP/2 front-end that rewrites requests for an HTTP/1.1 back-end and keeps
# the declared body length. A stream that ends before its declared body leaves
# the back-end waiting; a request that delivers its body is answered at once.
class H2Downgrade < Mock
  include Http2

  # `gateway_limit`: when the front-end gives up with a 504, or nil for never.
  def initialize(@tls : OpenSSL::SSL::Context::Server, @gateway_limit : Time::Span?)
  end

  private def serve(socket : TCPSocket)
    socket.read_timeout = Lab::IDLE_LIMIT
    stream = OpenSSL::SSL::Socket::Server.new(socket, @tls, sync_close: false)
    reader = Lab::Reader.new(stream, socket)
    reader.take(PREFACE_SIZE)
    send_frame(stream, SETTINGS, 0_u8, 0_u32, Bytes.empty)
    fields, body = Bytes.empty, Bytes.empty
    loop do
      type, flags, id, payload = read_frame(reader)
      case type
      when HEADERS then fields, body = payload, Bytes.empty
      when DATA    then body += payload
      else              next
      end
      next if flags & END_STREAM == 0
      stats.record(Lab.latin1(fields + body))
      if body_missing?(fields, body)
        limit = @gateway_limit
        return reader.stall if limit.nil?
        sleep limit
        send_frame(stream, HEADERS, END_STREAM | END_HEADERS, id, STATUS_504)
      else
        send_frame(stream, HEADERS, END_STREAM | END_HEADERS, id, STATUS_200)
      end
    end
  end

  private def body_missing?(fields : Bytes, body : Bytes) : Bool
    if Lab.latin1(fields).includes?("transfer-encoding")
      begin
        Lab::Reader.new(IO::Memory.new(body)).take_chunked
        false
      rescue IO::EOFError
        true
      end
    else
      declared_length(fields) > body.size
    end
  end

  # smugglex encodes content-length as a literal with static name index 28
  # (0x5c), then the length of the value, then its digits.
  private def declared_length(fields : Bytes) : Int32
    fields.each_with_index do |byte, index|
      next unless byte == 0x5c && index + 1 < fields.size
      value = fields[index + 2, Math.min(fields[index + 1].to_i32, fields.size - index - 2)]
      next if value.empty?
      next unless value.all? { |digit| 0x30 <= digit <= 0x39 }
      return String.new(value).to_i? || 0
    end
    0
  end
end

# Server context for the TLS targets. The self-signed certificate and its key
# live in a private temporary directory just long enough to be loaded.
def throwaway_tls : OpenSSL::SSL::Context::Server
  dir = File.tempname("smugglex-bench")
  Dir.mkdir(dir, 0o700)
  begin
    key, cert = File.join(dir, "key.pem"), File.join(dir, "cert.pem")
    args = ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=localhost",
            "-keyout", key, "-out", cert]
    openssl = Process.new("openssl", args)
    finished = Channel(Process::Status).new(1)
    spawn { finished.send(openssl.wait) }
    select
    when status = finished.receive
      raise "openssl could not create a certificate" unless status.success?
    when timeout(20.seconds)
      openssl.terminate(graceful: false)
      raise "openssl did not create a certificate in time"
    end
    context = OpenSSL::SSL::Context::Server.new
    context.certificate_chain = cert
    context.private_key = key
    context.alpn_protocol = "h2"
    context
  ensure
    FileUtils.rm_rf(dir)
  end
end

# ---------------------------------- targets ----------------------------------

# `expected`: check types that must be reported. `forbidden`: check types that
# must not be; a target that expects nothing forbids everything. Any other
# finding is shown but not judged, since one desync is often visible to several
# checks. `notes`: diagnostics that must be in the report. `signals`: detection
# signals that must be. `only`: run just this check. `tls`: scan `https`.
# `known_gap`: why the target is allowed to miss its expectations; it is then
# listed as GAP instead of FAIL.
record Target,
  name : String,
  mock : Mock,
  max_connections : Int32,
  expected : Array(String) = [] of String,
  forbidden : Array(String) = [] of String,
  notes : Array(String) = [] of String,
  signals : Array(String) = [] of String,
  only : String? = nil,
  tls : Bool = false,
  known_gap : String? = nil do
  def scan_args : Array(String)
    args = ["--json", "--timeout", SCAN_TIMEOUT.to_s]
    if check = only
      args << "--checks" << check
    end
    args << "--insecure" if tls
    args << "#{tls ? "https" : "http"}://#{Lab::HOST}:#{mock.port}/"
  end

  # Checks without which the scan did not do its job.
  def required_checks : Array(String)
    (check = only) ? [check] : ["cl-te", "te-cl", "h2c"]
  end
end

def targets(tls : OpenSSL::SSL::Context::Server) : Array(Target)
  [
    # --- nothing to find ---
    Target.new("plain", Origin.new, MAX_CONNS_CLEAN),
    Target.new("plain_50ms", Origin.new(delay: 50.milliseconds), MAX_CONNS_CLEAN),
    Target.new("plain_200kb", Origin.new(page: "y" * 200_000), MAX_CONNS_CLEAN),
    Target.new("cl_only", Origin.new(rule: :never), MAX_CONNS_CLEAN),
    Target.new("waf_ban", BanningWaf.new, MAX_CONNS_CLEAN),
    Target.new("waf_tarpit", TarpitWaf.new, MAX_CONNS_STALL),
    Target.new("h2c_native", H2cOrigin.new, MAX_CONNS_CLEAN, notes: ["h2c_upgrade_accepted"]),
    Target.new("h2c_101", H2cSilence.new, MAX_CONNS_CLEAN, notes: ["h2c_101_without_tunnel"]),
    Target.new("header_strict", HeaderHop.new("app", :rejected), MAX_CONNS_PARSE, only: "parser-discrepancy",
      notes: ["technique_rejected:space-before-colon=400"]),
    Target.new("header_lenient", HeaderHop.new("app", :visible), MAX_CONNS_PARSE, only: "parser-discrepancy"),
    Target.new("cl0_clean", Origin.new, MAX_CONNS_CL0_CLEAN, only: "cl-0"),
    Target.new("zerocl_clean", Origin.new, MAX_CONNS_0CL_CLEAN, only: "0-cl",
      notes: ["zero_cl_no_early_response:get"]),
    Target.new("zerocl_cl0", BodilessChain.new, MAX_CONNS_0CL_CLEAN, only: "0-cl"),
    # --- vulnerable ---
    Target.new("h2c_tunnel", H2cFront.new, MAX_CONNS_CLEAN, expected: ["h2c"],
      forbidden: ["cl-te", "te-cl", "te-te", "cl-edge"]),
    Target.new("h2c_tls", TlsFront.new(tls, H2cFront.new), MAX_CONNS_H2, expected: ["h2c"],
      only: "h2c", tls: true),
    Target.new("clte", Chain.new(front: :never, back: :strict), MAX_CONNS_CHAIN,
      expected: ["cl-te"], forbidden: ["te-cl"]),
    Target.new("tecl", Chain.new(front: :strict, back: :never), MAX_CONNS_CHAIN,
      expected: ["te-cl"], forbidden: ["cl-te"]),
    Target.new("clte_obf", Chain.new(front: :strict, back: :space_before_colon), MAX_CONNS_CHAIN,
      expected: ["cl-te"], forbidden: ["te-cl"]),
    Target.new("clte_obf_fast",
      Chain.new(front: :strict, back: :space_before_colon, back_limit: 0.5.seconds), MAX_CONNS_CHAIN,
      expected: ["cl-te"], forbidden: ["te-cl"]),
    Target.new("h2_hang", H2Downgrade.new(tls, gateway_limit: nil), MAX_CONNS_H2,
      expected: ["h2-downgrade"], only: "h2-downgrade", tls: true),
    Target.new("h2_504", H2Downgrade.new(tls, gateway_limit: 2.seconds), MAX_CONNS_H2,
      expected: ["h2-downgrade"], only: "h2-downgrade", tls: true),
    Target.new("header_hv", HeaderHop.new("edge", :hidden, HeaderHop.new("app", :visible)), MAX_CONNS_SPLIT,
      expected: ["parser-discrepancy"], only: "parser-discrepancy"),
    Target.new("header_vh", HeaderHop.new("edge", :visible, HeaderHop.new("app", :hidden)), MAX_CONNS_SPLIT,
      expected: ["parser-discrepancy"], only: "parser-discrepancy"),
    Target.new("cl0_chain", BodilessChain.new, MAX_CONNS_CL0, expected: ["cl-0"], only: "cl-0",
      signals: ["cl0_parsed_by_back_end"]),
    Target.new("cl0_single", BodilessOrigin.new, MAX_CONNS_CL0, expected: ["cl-0"], only: "cl-0",
      signals: ["cl0_parsed_by_front_end"]),
    Target.new("zerocl_chain", EarlyChain.new, MAX_CONNS_ZERO_CL, expected: ["0-cl"], only: "0-cl",
      signals: ["early_response_before_body"]),
  ]
end

# --------------------------------- reporting ---------------------------------

enum Verdict
  Pass
  Gap
  Fail
  Error
end

record Result, target : Target, scan : Lab::Scan, connections : Int32, unique : Int32, body_bytes : Int64 do
  # What disagrees with the expectations.
  getter problems : Array(String) do
    found = scan.vulnerable_types
    list = (target.expected - found).map { |type| "missed #{type}" }
    wrong = target.expected.empty? ? found : found & target.forbidden
    list.concat(wrong.map { |type| "wrongly reported #{type}" })
    noted = scan.checks.flat_map { |check| Lab.strings(check, "diagnostics") }
    list.concat((target.notes - noted).map { |note| "no note #{note}" })
    signals = scan.vulnerable.flat_map { |check| Lab.strings(check, "detection_signals") }
    list.concat((target.signals - signals).map { |signal| "no signal #{signal}" })
    if connections > target.max_connections
      list << "#{connections} connections, limit #{target.max_connections}"
    end
    list
  end

  def verdict : Verdict
    return Verdict::Error if scan.error
    return Verdict::Pass if problems.empty?
    target.known_gap ? Verdict::Gap : Verdict::Fail
  end

  def print : Nil
    puts "%-14s %5d %5d %6d %9s %6.1f  %-7s %s" % [
      target.name, connections, target.max_connections, unique, body_bytes.humanize_bytes(precision: 3),
      scan.seconds, verdict.to_s.upcase, scan.error || problems.join("; "),
    ]
    note = target.known_gap
    puts "    known gap: #{note}" if note && verdict.gap?
    puts "    known gap is closed, drop `known_gap` from this target" if note && verdict.pass?
    scan.checks.each do |check|
      type = Lab.check_type(check)
      if scan.vulnerable.includes?(check)
        puts "    found #{type} (payload #{check["payload_index"]?}): #{Lab.strings(check, "detection_signals").join(", ")}"
      end
      diagnostics = Lab.strings(check, "diagnostics")
      puts "    note  #{type}: #{diagnostics.join(", ")}" unless diagnostics.empty?
    end
  end
end

def measure(target : Target) : Result
  stats = target.mock.stats
  scan = Lab.scan(target.scan_args, TARGET_CAP, target.required_checks, -> { stats.connections > 0 })
  Result.new(target, scan, stats.connections, stats.requests.size, stats.body_bytes)
end

def main : Int32
  return 2 unless Lab.smugglex_ready?

  selected = Lab.select_named(targets(throwaway_tls), ARGV, &.name)
  unless Lab::PortWatch.start
    STDERR.puts "ERROR: no local TCP port became available, try again later"
    return 2
  end

  # Last resort: should the harness itself get stuck, do not hang the caller.
  spawn do
    sleep BENCH_CAP
    STDERR.puts "ERROR: the bench did not finish within #{BENCH_CAP.total_seconds.to_i}s"
    exit 2
  end

  puts "#{Lab.smugglex_path}\n#{selected.size} targets in parallel, at most #{TARGET_CAP.total_seconds.to_i}s each\n\n"
  selected.each(&.mock.start)
  started = Time.instant
  finished = Channel(Result).new(selected.size)
  selected.each { |target| spawn { finished.send(measure(target)) } }
  results = selected.map { finished.receive }.sort_by! { |result| selected.index!(result.target) }

  puts "%-14s %5s %5s %6s %9s %6s  %-7s %s" % %w[Target Conns Max Unique Body Secs Verdict Detail]
  puts "-" * 100
  results.each(&.print)

  tally = results.map(&.verdict).tally
  summary = Verdict.values.map { |verdict| "#{tally[verdict]? || 0} #{verdict.to_s.upcase}" }.join(", ")
  puts "\n#{summary} in #{started.elapsed.total_seconds.round(1)}s"
  return 2 if tally.has_key?(Verdict::Error)
  tally.has_key?(Verdict::Fail) ? 1 : 0
end

exit(main)
