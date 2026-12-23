# Local smuggling-lab validation harness for smugglex.
#
# Spins up a series of socket-level fake backends, each simulating a distinct
# scenario (real smuggling, benign-noisy backend, slow POST handler, etc.),
# invokes the smugglex binary against each, parses the JSON output, and reports
# whether the verdict matches expectations.
#
# Run from the repository root:
#     crystal run lab/validate.cr                   # every scenario
#     crystal run lab/validate.cr -- FP_clean       # only these
#     SMUGGLEX=/path/to/smugglex crystal run lab/validate.cr
#
# Exit status: 0 all scenarios as expected, 1 at least one FAIL, 2 at least one
# ERROR (the scan did not really happen, so its verdict means nothing).

require "./support"

# smugglex `--timeout`, and the hard cap for one scenario and for the whole run.
SCAN_TIMEOUT = 6
SCENARIO_CAP = 90.seconds
TOTAL_CAP    = 120.seconds

# How long the front-end waits for the Content-Length bytes a client announced.
BODY_WAIT = 2.seconds

# ----------------------------- response helpers -----------------------------

def http_response(body : String, status : String = "200 OK") : Bytes
  Lab.http_response(body, status)
end

# Body sizes chosen to give the body-divergence heuristic clear signal:
# NORMAL_BODY is large (500 B), SMALL_ERROR_BODY is below MIN_BYTES (3 B),
# DESYNC_BODY is well over MIN_BYTES but far below NORMAL_BODY (80 B vs 500 B
# = 16% — clearly diverges per CONTROL_BODY_DIVERGENCE_PCT=75 rule).
NORMAL_BODY      = "X" * 500
SMALL_ERROR_BODY = "ERR"
DESYNC_BODY      = "D" * 80

# ----------------------------- request inspection ---------------------------

# State of one scenario's backend. Every scenario owns an instance, so scenarios
# can run side by side.
class BackendState
  # Upstream connections left out of step by a mis-framed request.
  property poisoned = 0
  # GET requests seen so far.
  property gets = 0
end

# How a chunked-reading back-end sees the bytes that a Content-Length front-end
# forwards. This, not the presence of a header, is what makes a chain
# vulnerable: a request whose two framings agree is harmless.
enum Framing
  Aligned # both hops end the request at the same byte
  Starved # the chunked body is cut short: the back-end waits for more
  Surplus # bytes follow the last chunk: they prefix the next request
end

# One request to a scenario backend.
class Exchange
  getter sock : TCPSocket
  getter head : String     # request line and headers
  getter forwarded : Bytes # the Content-Length bytes a front-end would forward
  getter n : Int32         # 1-indexed request count of this scenario
  getter state : BackendState

  def initialize(@sock, @head, @forwarded, @n, @state)
  end

  def respond(body : String, status : String = "200 OK")
    sock.write(http_response(body, status))
  end

  def get? : Bool
    Lab.request_method(head) == "GET"
  end

  # Any mention of the header, however obfuscated.
  def transfer_encoding? : Bool
    head.downcase.includes?("transfer-encoding")
  end

  def body? : Bool
    transfer_encoding? || (Lab.content_length(head) || 0) > 0
  end

  def framing : Framing
    return Framing::Aligned unless Lab::ChunkedRule::Strict.match?(head) && Lab.content_length(head)
    back_end = Lab::Reader.new(IO::Memory.new(forwarded))
    back_end.take_chunked
    back_end.buffer.empty? ? Framing::Aligned : Framing::Surplus
  rescue IO::EOFError
    Framing::Starved
  rescue Lab::MalformedChunk
    Framing::Aligned # rejected on the spot, nothing is left behind
  end
end

# --------------------------- scenario implementations -----------------------

# Always returns a normal fast response — nothing suspicious anywhere.
def clean(x : Exchange)
  x.respond(NORMAL_BODY)
end

# Every POST is slow (~1.4s). The method-matched POST baseline should
# lift the threshold so a POST attack at ~1.4s does NOT flag.
def slow_post_uniform(x : Exchange)
  sleep 1.4.seconds unless x.get?
  x.respond(NORMAL_BODY)
end

# Backend always returns 504. Baseline majority is 504 → status signal
# must be suppressed.
def uniform_504(x : Exchange)
  x.respond("Gateway timeout", "504 Gateway Timeout")
end

# One slow baseline GET (1500ms) creates a high-variance baseline. A
# borderline 1200ms attack must NOT flag (noise-aware threshold + variance
# demotion).
def noisy_baseline(x : Exchange)
  if x.n == 1
    sleep 1.5.seconds
  elsif x.n > 3 && !x.get?
    sleep 1.2.seconds
  end
  x.respond(NORMAL_BODY)
end

# POSTs with body are slow (mimicking expensive serverside processing for
# any non-empty body); CL:0 POSTs and GETs are fast. Attack with TE body and
# control with padded body both look slow — control comparison must reject.
def heavy_post_uniform(x : Exchange)
  sleep 2.0.seconds if x.body?
  x.respond(NORMAL_BODY)
end

# ---- True-positive scenarios ----
#
# These react to how the forwarded body frames (see `Framing`), never to a mere
# Transfer-Encoding header. A backend that treats every request carrying the
# header the same way is not vulnerable: see the FP_te_header_* scenarios.

# Backend gives up at once on a body that is cut short. Classic CL.TE
# status-code signal.
def tp_clte_status(x : Exchange)
  if x.framing.starved?
    x.respond("Gateway timeout", "504 Gateway Timeout")
  else
    x.respond(NORMAL_BODY)
  end
end

# Backend waits 2s for the rest of a body that is cut short, then answers
# normally. Timing-only signal: the same header with consistent framing, and
# every other shape, is fast.
def tp_clte_timing(x : Exchange)
  sleep 2.0.seconds if x.framing.starved?
  x.respond(NORMAL_BODY)
end

# A route that is slow for EVERY request with a body and answers them all alike,
# so neither timing nor status nor body tells a mis-framed request from a
# well-framed one. Only the GET that later draws the upstream connection a
# mis-framed request left out of step gets a divergent body. The slow controls
# must not end the check before the second-request probe looks for exactly that.
def tp_followup_desync(x : Exchange)
  if x.body?
    x.state.poisoned = 1 unless x.framing.aligned?
    sleep 1.second
    x.respond(SMALL_ERROR_BODY)
  elsif x.get? && x.state.poisoned > 0
    x.state.poisoned = 0
    x.respond(DESYNC_BODY)
  else
    x.respond(NORMAL_BODY)
  end
end

# ---- Second-request (stateful) desync true positives ----
#
# The backend answers as soon as it has the request headers, so the smuggling
# request itself gets a clean, fast 200 whatever its body looks like: NO
# timing/status anomaly on the attack response at all. A mis-framed body still
# leaves the upstream connection out of step, and the FOLLOWING request on it is
# misread. The only detection pathway is the unconditional second-request probe
# (plant + follow-up divergence). Before that probe existed, smugglex missed
# this entirely.
#
# The proxy opens a new upstream connection for each POST and then pools it for
# the GETs that follow, so a well-framed POST restores a healthy connection.

# Yields for a GET that reuses a poisoned connection; answers all the rest.
def second_request(x : Exchange, recovers : Bool, &)
  if !x.get?
    x.state.poisoned = x.framing.aligned? ? 0 : 1
    x.respond(NORMAL_BODY) # clean 200, fast — no anomaly
  elsif x.state.poisoned > 0
    x.state.poisoned = 0 if recovers
    yield
  else
    x.respond(NORMAL_BODY)
  end
end

# Classic second-request CL.TE: the next request is read with a smuggled prefix
# (`GGET / ...`) and refused with 405.
def tp_second_request_status(x : Exchange)
  second_request(x, recovers: true) { x.respond("Method Not Allowed", "405 Method Not Allowed") }
end

# Second-request desync where the poisoned follow-up keeps the 200 status but
# returns a structurally smaller body (the smuggled prefix truncated the
# response). Exercises the body-divergence branch of the second-request probe
# rather than the status-divergence branch.
def tp_second_request_body(x : Exchange)
  second_request(x, recovers: true) { x.respond(SMALL_ERROR_BODY) }
end

# Persistent desync: the backend never gets back in step, so EVERY follow-up GET
# diverges (3/3) until the connection is replaced. Distinct from the single-shot
# 405 case and exercises the probe's full-divergence path.
def tp_second_request_persistent(x : Exchange)
  second_request(x, recovers: false) { x.respond("Bad Request", "400 Bad Request") }
end

# ---- Additional realistic FP scenarios ----

# A single, one-off 404 blip on the first post-baseline follow-up GET that does
# NOT recur. The second-request probe requires follow-up divergence to reproduce
# across TWO independent plant+probe sequences, so a non-recurring transient must
# be rejected. The harness sends 3 GET baseline probes first, so GET #4 is the
# first follow-up of the probe's first sequence; the second sequence (GETs #7-9)
# sees only clean 200s and breaks reproduction.
def fp_transient_404(x : Exchange)
  if x.get? && (x.state.gets += 1) == 4
    x.respond("Not Found", "404 Not Found")
    return
  end
  x.respond(NORMAL_BODY)
end

# An upstream that is healthy for the baseline window but then becomes
# overloaded and returns 503 (Service Unavailable, a 5xx) to every subsequent
# request — including the second-request probe's follow-up GETs. 5xx follow-up
# responses must be IGNORED by the second-request probe (gateway/server errors
# are flake-prone and handled by the timing/status confirmation path), so even
# though the 503 body differs sharply from the baseline body this must NOT flag.
def fp_followup_503_overload(x : Exchange)
  if x.n <= 3
    x.respond(NORMAL_BODY) # baseline window → healthy 200
  else
    x.respond("Service Unavailable", "503 Service Unavailable")
  end
end

# A backend that returns 405 to any request carrying a body (TE or non-zero CL)
# — e.g. an endpoint that only accepts bodyless GET/HEAD — while plain follow-up
# GETs return the normal 200. The smuggling (TE) request gets a 405, but that is
# the attack response itself, not a poisoned follow-up: the follow-up GETs are
# clean. A naive detector keying on "TE request returns a different status" would
# flag; the second-request probe (which only inspects follow-ups) must not.
def fp_te_request_405(x : Exchange)
  if x.body?
    x.respond("Method Not Allowed", "405 Method Not Allowed")
  else
    x.respond(NORMAL_BODY)
  end
end

# A WAF in front of a healthy backend rejects any request carrying
# Transfer-Encoding with a small 403 body. Non-TE shapes pass through to
# the backend and return the normal substantial body. Status differs (200
# vs 403), body sizes differ — looks suspicious to a naive detector, but
# is not desync.
def fp_waf_blocks_te(x : Exchange)
  if x.transfer_encoding?
    x.respond("Forbidden by WAF", "403 Forbidden")
  else
    x.respond(NORMAL_BODY)
  end
end

# A single healthy server that does its slow work for any request with a body and
# only then finds out that the chunk data is broken, which it answers with an
# error page. Well-framed requests are just as slow but get the normal page. The
# different page is ordinary input validation: no second hop disagrees with it,
# so it must not count as evidence when the timing does not differ. (`starved?`
# stands in for "broken" here; only the probes have such a body.)
def fp_late_chunk_error(x : Exchange)
  sleep 1.second if x.body?
  x.respond(x.framing.starved? ? SMALL_ERROR_BODY : NORMAL_BODY)
end

# Backend (or WAF) that answers 504 to any request carrying Transfer-Encoding,
# including one whose chunked body and Content-Length agree. It reacts to the
# header, not to a framing disagreement, so a control request that keeps the
# header gets the very same answer.
def fp_te_header_504(x : Exchange)
  if x.transfer_encoding?
    x.respond("Gateway timeout", "504 Gateway Timeout")
  else
    x.respond(NORMAL_BODY)
  end
end

# Same, but slow instead of 504: e.g. a proxy that buffers or inspects every
# chunked request before passing it on.
def fp_te_header_slow(x : Exchange)
  sleep 2.0.seconds if x.transfer_encoding?
  x.respond(NORMAL_BODY)
end

# Backend with natural body-size jitter on every response (A/B testing,
# server-side rendering variation, multiple cache variants). No timing
# or status anomalies — only body size varies within ±4% of the
# canonical NORMAL_BODY length. Validates that the body-divergence and
# follow-up-divergence heuristics do not over-trigger on natural
# per-request body variability inside the similarity threshold.
def fp_natural_body_jitter(x : Exchange)
  # Deterministic jitter 480..520 B = within ~92% of 500 B (per
  # CONTROL_BODY_DIVERGENCE_PCT=75 rule, anything ≥ 75% similar is NOT
  # divergent). No timing/status anomalies — pure body variation.
  jitter = (x.n * 7919) % 41 # 0..40
  body = "X" * (480 + jitter)
  x.respond(body)
end

# Backend occasionally returns 504 (~5% of post-baseline requests) due
# to realistic upstream flakiness (e.g., periodic backend GC pauses,
# sparse upstream load spikes). The strict-majority confirmation rule +
# all-retries-required for status-only signals must suppress detection.
#
# NOTE: Pathologically high flake rates (≥20%) are a known limitation —
# they can still false-confirm with low probability when retry seeds
# align unfavorably. Distinguishing high-rate intermittent failures from
# real status-only smuggling would require statistical sampling across
# multiple payload variants, which conflicts with the exit-first design.
def fp_intermittent_504(x : Exchange)
  # Deterministic pseudo-random based on request number so the test is
  # reproducible. ~5% post-baseline failure rate — realistic for a
  # marginally-healthy backend, well below the false-confirmation
  # threshold (0.05^3 = 0.0125%).
  rng = Random.new((x.n.to_u64 &* 1000003_u64))
  is_failure = x.n > 3 && rng.rand < 0.05
  if is_failure
    x.respond("Gateway timeout", "504 Gateway Timeout")
  else
    x.respond(NORMAL_BODY)
  end
end

# ---------------------------- harness --------------------------------------

# Substrings that MUST appear in detection_signals (each entry only needs to be
# a prefix/substring of some signal). Empty for non-vulnerable scenarios. Lets
# the harness validate not just the verdict but also that the *intended* signal
# pathway is what produced it.
record Scenario,
  name : String,
  handler : Proc(Exchange, Nil),
  expected_vulnerable : Bool,
  required_signal_substrings : Array(String) = [] of String,
  notes : String = ""

SCENARIOS = [
  # Negatives (must NOT flag)
  Scenario.new(
    "FP_clean",
    ->clean(Exchange),
    expected_vulnerable: false,
    notes: "benign backend, no anomalies",
  ),
  Scenario.new(
    "FP_slow_post_uniform",
    ->slow_post_uniform(Exchange),
    expected_vulnerable: false,
    notes: "all POSTs ~1.4s; method-matched baseline must suppress",
  ),
  Scenario.new(
    "FP_uniform_504",
    ->uniform_504(Exchange),
    expected_vulnerable: false,
    notes: "baseline majority 504; status signal must be suppressed",
  ),
  Scenario.new(
    "FP_noisy_baseline",
    ->noisy_baseline(Exchange),
    expected_vulnerable: false,
    notes: "one slow baseline GET; borderline POST must not flag",
  ),
  Scenario.new(
    "FP_heavy_post",
    ->heavy_post_uniform(Exchange),
    expected_vulnerable: false,
    notes: "all POSTs-with-body slow; control comparison + R10 early termination",
  ),
  Scenario.new(
    "FP_waf_blocks_te",
    ->fp_waf_blocks_te(Exchange),
    expected_vulnerable: false,
    notes: "WAF returns 403 on TE shapes; not smuggling — should not flag",
  ),
  Scenario.new(
    "FP_natural_body_jitter",
    ->fp_natural_body_jitter(Exchange),
    expected_vulnerable: false,
    notes: "natural body-size variation within similarity threshold; no anomalies",
  ),
  Scenario.new(
    "FP_intermittent_504",
    ->fp_intermittent_504(Exchange),
    expected_vulnerable: false,
    notes: "~5% transient 504s; strict-majority confirmation must suppress",
  ),
  Scenario.new(
    "FP_followup_503_overload",
    ->fp_followup_503_overload(Exchange),
    expected_vulnerable: false,
    notes: "post-baseline 503s; 5xx follow-ups must be ignored by second-request probe",
  ),
  Scenario.new(
    "FP_te_request_405",
    ->fp_te_request_405(Exchange),
    expected_vulnerable: false,
    notes: "TE/body requests get 405 but follow-up GETs are clean — attack-response status diff is not desync",
  ),
  Scenario.new(
    "FP_transient_404",
    ->fp_transient_404(Exchange),
    expected_vulnerable: false,
    notes: "one-off 404 on a single follow-up; second-request probe's reproduction requirement must reject",
  ),
  Scenario.new(
    "FP_te_header_504",
    ->fp_te_header_504(Exchange),
    expected_vulnerable: false,
    notes: "504 for every TE request, well-framed ones too — reacts to the header, not to framing",
  ),
  Scenario.new(
    "FP_te_header_slow",
    ->fp_te_header_slow(Exchange),
    expected_vulnerable: false,
    notes: "every TE request is slow, well-framed ones too — reacts to the header, not to framing",
  ),
  Scenario.new(
    "FP_late_chunk_error",
    ->fp_late_chunk_error(Exchange),
    expected_vulnerable: false,
    notes: "broken chunk data gets an error page as slowly as any other body — input validation, not a desync",
  ),
  # Positives (must flag)
  Scenario.new(
    "TP_clte_status",
    ->tp_clte_status(Exchange),
    expected_vulnerable: true,
    required_signal_substrings: ["status_504"],
    notes: "504 only when the chunked body is cut short — classic status signal",
  ),
  Scenario.new(
    "TP_clte_timing",
    ->tp_clte_timing(Exchange),
    expected_vulnerable: true,
    required_signal_substrings: ["timing_anomaly"],
    notes: "slow only when the chunked body is cut short, other shapes fast",
  ),
  Scenario.new(
    "TP_followup_desync",
    ->tp_followup_desync(Exchange),
    expected_vulnerable: true,
    required_signal_substrings: ["followup_divergence"],
    notes: "every body is slow, so only the poisoned follow-up GETs reveal the desync",
  ),
  Scenario.new(
    "TP_second_request_status",
    ->tp_second_request_status(Exchange),
    expected_vulnerable: true,
    required_signal_substrings: ["second_request_desync"],
    notes: "attack response is a clean 200; only the poisoned follow-up (405) reveals the desync",
  ),
  Scenario.new(
    "TP_second_request_body",
    ->tp_second_request_body(Exchange),
    expected_vulnerable: true,
    required_signal_substrings: ["second_request_desync"],
    notes: "poisoned follow-up keeps 200 but returns a truncated body — body-divergence path of the probe",
  ),
  Scenario.new(
    "TP_second_request_persistent",
    ->tp_second_request_persistent(Exchange),
    expected_vulnerable: true,
    required_signal_substrings: ["second_request_desync"],
    notes: "persistent poison — every follow-up diverges (3/3) until the upstream connection recycles",
  ),
]

def serve_one(sock : TCPSocket, n : Int32, handler : Proc(Exchange, Nil), state : BackendState)
  reader = Lab::Reader.new(sock, sock)
  head = Lab.latin1(reader.until("\r\n\r\n"))
  length = Lab.content_length(head) || 0
  forwarded = begin
    reader.within(BODY_WAIT) { reader.take(length) }
  rescue IO::Error
    reader.buffer # the client announced more than it sent
  end
  handler.call(Exchange.new(sock, head, forwarded, n, state))
  Lab.hang_up(sock)
rescue IO::Error
  # The scanner left — scenarios are best-effort.
ensure
  Lab.release(sock)
end

# Serves `sc` on an ephemeral port until the process exits. Returns the port and
# a way to ask how many connections arrived.
def start_backend(sc : Scenario) : {Int32, Proc(Int32)}
  server = TCPServer.new(Lab::HOST, 0)
  state = BackendState.new
  count = 0
  spawn do
    while sock = server.accept?
      count += 1
      spawn serve_one(sock, count, sc.handler, state)
    end
  end
  {server.local_address.port, -> { count }}
end

record Evaluation, scenario : Scenario, scan : Lab::Scan do
  def vulnerable? : Bool
    !scan.vulnerable.empty?
  end

  def signals : Array(String)
    scan.vulnerable.flat_map { |check| Lab.strings(check, "detection_signals") }
  end

  def missing_signals : Array(String)
    return [] of String unless vulnerable?
    scenario.required_signal_substrings.reject { |needle| signals.any?(&.includes?(needle)) }
  end

  # ERROR comes first: without a real scan there is no verdict to compare, and
  # an unreachable backend would otherwise pass every FP scenario.
  def verdict : String
    return "ERROR" if scan.error
    vulnerable? == scenario.expected_vulnerable && missing_signals.empty? ? "PASS" : "FAIL"
  end

  def detail : String
    parts = [] of String
    scan.error.try { |error| parts << error }
    if vulnerable?
      parts << "confidence=#{scan.vulnerable.last["confidence"]?}" << "signals=#{signals}"
    end
    parts << "missing_signals=#{missing_signals}" unless missing_signals.empty?
    parts.join(" ")
  end

  def print : Nil
    actual = scan.error ? "?" : vulnerable?.to_s
    puts "%s %-29s %-9s %-7s %6.1f  %-7s  %s" % [
      verdict == "PASS" ? " " : "!", scenario.name, scenario.expected_vulnerable, actual,
      scan.seconds, verdict, detail,
    ]
  end
end

def evaluate_scenario(sc : Scenario) : Evaluation
  port, connections = start_backend(sc)
  args = ["--quiet", "--format", "json", "--checks", "cl-te", "--timeout", SCAN_TIMEOUT.to_s]
  args << "http://#{Lab::HOST}:#{port}/"
  Evaluation.new(sc, Lab.scan(args, SCENARIO_CAP, ["cl-te"], -> { connections.call > 0 }))
end

def main : Int32
  return 2 unless Lab.smugglex_ready?
  selected = Lab.select_named(SCENARIOS, ARGV, &.name)
  unless Lab::PortWatch.start
    STDERR.puts "ERROR: no local TCP port became available, try again later"
    return 2
  end

  # Last resort: should the harness itself get stuck, do not hang the caller.
  spawn do
    sleep TOTAL_CAP
    STDERR.puts "ERROR: the scenarios did not finish within #{TOTAL_CAP.total_seconds.to_i}s"
    exit 2
  end

  puts "#{Lab.smugglex_path}\n#{selected.size} scenarios in parallel, at most #{SCENARIO_CAP.total_seconds.to_i}s each\n\n"
  started = Time.instant
  finished = Channel(Evaluation).new(selected.size)
  selected.each { |sc| spawn { finished.send(evaluate_scenario(sc)) } }
  results = selected.map { finished.receive }.sort_by! { |result| selected.index!(result.scenario) }

  puts "  %-29s %-9s %-7s %6s  %-7s  %s" % %w[Scenario Expected Actual Secs Verdict Detail]
  puts "-" * 100
  results.each(&.print)

  failures = results.reject { |result| result.verdict == "PASS" }
  puts
  if failures.empty?
    puts "All #{results.size} scenarios passed in #{started.elapsed.total_seconds.round(1)}s."
    return 0
  end
  puts "#{failures.size} / #{results.size} scenario(s) failed in #{started.elapsed.total_seconds.round(1)}s: " \
       "#{failures.map { |result| "#{result.scenario.name} (#{result.verdict})" }.join(", ")}"
  failures.any? { |result| result.verdict == "ERROR" } ? 2 : 1
end

exit(main)
