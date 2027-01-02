# Lab — end-to-end validation harness

Two [Crystal](https://crystal-lang.org) programs that run the **actual**
`smugglex` binary against local mock targets. They complement `cargo test`,
which exercises the library in isolation, by verifying the full CLI → output
pipeline.

| Program | Question it answers | Targets |
|---------|---------------------|---------|
| [`validate.cr`](validate.cr) | Does the `cl-te` check reach the right verdict **through the intended signal**? | 20 scripted backends, one per detection pathway |
| [`bench.cr`](bench.cr) | Does a **default scan** report the right check type, and **how many requests** does it cost? | 26 servers, including real two-tier chains, h2c tunnels and TLS HTTP/2 |

[`support.cr`](support.cr) holds what both share. For a chain to scan by hand,
see [`desync/`](desync/README.md).

## Usage

```sh
ruto lab               # builds the release binary + runs validate.cr
ruto lab-bench         # builds the release binary + runs bench.cr

# only some scenarios / targets
ruto lab -- FP_clean TP_clte_status
ruto lab-bench -- plain clte

# another build (relative paths start at the current directory)
SMUGGLEX=/path/to/smugglex crystal run lab/validate.cr
SMUGGLEX=/path/to/smugglex crystal run lab/bench.cr
```

Everything runs in parallel on ephemeral `127.0.0.1` ports, about a minute per
program. The `openssl` command must be available for `bench.cr`: it creates a
throwaway certificate for the TLS targets, which is deleted once loaded.

| Exit status | Meaning |
|---|---|
| 0 | Everything as expected (known gaps included) |
| 1 | At least one `FAIL`: smugglex behaved differently than expected |
| 2 | At least one `ERROR`, or the program could not start |

### ERROR is not FAIL

An unreachable target yields no findings, exactly like a clean one. So a scan
counts only if it really took place, and is reported as `ERROR` when

- smugglex reports a batch- or target-level `error`, or a `check_failed`
  diagnostic, or leaves out a check that was asked for;
- there is no usable JSON, or the exit code contradicts the report;
- the target never saw a connection;
- the scan is still running at its hard cap (90 s);
- local connections failed meanwhile. smugglex drops a probe it cannot connect,
  so a machine that runs out of local TCP ports looks like a clean target. Check
  `netstat -an -p tcp | grep -c TIME_WAIT`, wait, and run again.

# validate.cr

Each scenario is a small socket-level "backend" that produces a deterministic
response pattern. The harness runs `smugglex --quiet --format json --checks
cl-te --timeout 6 http://127.0.0.1:<port>/` against each and compares:

1. **Verdict** — was `vulnerable` reported as expected?
2. **Required signals** — for true-positive scenarios, the harness asserts
   that the *specific* detection pathway under test fired (e.g.,
   `followup_divergence` for the second-request scenario), not just that
   *some* detection happened.

## Scenarios

### False positives (must NOT flag)

| Name | Backend behavior | What it exercises |
|------|-----------------|---|
| `FP_clean` | Always 200, fast, normal body | Baseline sanity — no anomalies → no detection |
| `FP_slow_post_uniform` | All POSTs ~1.4 s, GETs fast | Method-matched POST baseline lifting the threshold |
| `FP_uniform_504` | Everything returns 504 | Baseline-majority-timeout suppression of status signal |
| `FP_noisy_baseline` | One slow (1.5 s) baseline GET, borderline 1.2 s POSTs | Noise-aware threshold (`max + buffer`) |
| `FP_heavy_post` | POSTs with body slow, CL:0 POSTs and GETs fast | Raising the threshold to what an ordinary body costs on this route |
| `FP_waf_blocks_te` | WAF returns 403 on TE shapes, 200 otherwise | Verifies the scanner does not over-interpret WAF-shaped status/body differences as smuggling |
| `FP_natural_body_jitter` | Every response body varies ±4% (480–520 B) within similarity threshold | Body/follow-up divergence heuristics do not over-trigger on natural backend variability |
| `FP_intermittent_504` | ~5% of post-baseline requests return 504 (realistic flake rate) | Strict-majority confirmation + all-retries-for-status-only suppress sparse intermittent failures. Pathologically high flake rates (≥20%) remain a known limitation. |
| `FP_followup_503_overload` | Healthy during baseline, then every request (incl. follow-ups) returns 503 | The second-request probe ignores 5xx follow-up responses (overload/flake), so an overloaded upstream does not look like desync |
| `FP_te_request_405` | Any request with a body (TE or non-zero CL) gets 405; plain GETs stay 200 | The attack response differing in status is not itself desync — the second-request probe only inspects *follow-up* responses, which stay clean |
| `FP_te_header_504` | Any request with a `Transfer-Encoding` header gets 504, well-framed ones too | Reacting to the header is not a desync: a control request that keeps the header gets the same 504 |
| `FP_te_header_slow` | Any request with a `Transfer-Encoding` header takes 2 s, well-framed ones too | Same, for the timing signal |
| `FP_late_chunk_error` | Every request with a body is slow; broken chunk data gets an error page after the same delay | A different page is input validation, not a desync, when the timing does not differ from the control |
| `FP_transient_404` | A single, one-off 404 on the first follow-up GET that does not recur | The second-request probe requires divergence to reproduce across two independent plant+probe sequences, rejecting non-recurring transients |

### True positives (must flag)

| Name | Backend behavior | Signal exercised |
|------|-----------------|---|
| `TP_clte_status` | A body that is cut short gets 504 at once | `status_504` |
| `TP_clte_timing` | A body that is cut short takes 2 s, all other shapes are fast | `timing_anomaly` |
| `TP_followup_desync` | Every request with a body is slow with the same small error page, but the GET that follows a mis-framed one returns a divergent body | `followup_divergence` *(slow controls must not end the check before the second-request probe)* |
| `TP_second_request_status` | The attack itself returns a clean fast 200; the *next* request is poisoned and returns 405 | `second_request_desync` |
| `TP_second_request_body` | The attack returns a clean 200; the poisoned follow-up keeps 200 but returns a truncated body | `second_request_desync` |
| `TP_second_request_persistent` | The attack poisons the upstream connection for good; every follow-up diverges (3/3) | `second_request_desync` |

`TP_followup_desync` and the second-request scenarios are constructed so that
*only* the named signal can reveal the desync, which verifies that detection
pathway in isolation.

### Vulnerable means mis-framed

True-positive backends never react to the mere presence of a
`Transfer-Encoding` header. They take the `Content-Length` bytes a front-end
would forward and decode them as chunked, like the back-end of a CL.TE chain:

| Result | Example | Effect |
|---|---|---|
| `Aligned` | `Content-Length: 11`, `1\r\nZ\r\n0\r\n\r\n` | Both hops agree, nothing happens |
| `Starved` | `Content-Length: 4`, `1\r\nZ\r\nQ\r\n\r\n` | The back-end waits for the rest of the body |
| `Surplus` | `Content-Length: 6`, `0\r\n\r\nG` | `G` becomes the prefix of the next request |

### Second-request (stateful) desync

The three `TP_second_request_*` scenarios model the classic "second-request"
CL.TE signature: the smuggling request itself elicits a perfectly normal, fast
`200` response (no timing or status anomaly at all), and the desync only
surfaces on the **following** request that reuses the poisoned proxy↔backend
connection. These are *stateful* — a mis-framed request leaves the upstream
connection out of step and the next GET runs into it, while a well-framed
request restores it. Each scenario has its own state.

Detecting them requires smugglex's unconditional **second-request probe**: when
the main payload loop finds no direct anomaly, it plants a TE payload and sends
fresh follow-up GETs, looking for structural (non-5xx status or body)
divergence from the baseline that **reproduces across two independent
plant+probe sequences**. This is the same pathway that detects the real
socket-level desync in [`desync/`](desync/README.md), whose CL.TE attack also
returns a benign `200` and only corrupts the next request on the shared backend
connection.

## Adding a scenario

Add a handler method to `validate.cr`:

```crystal
def my_scenario(x : Exchange)
  # `x.head`     request line and headers
  # `x.framing`  Aligned / Starved / Surplus, see above
  # `x.body?`    whether the request announces a body
  # `x.n`        request count of this scenario (1-indexed)
  # `x.state`    state that lives as long as the scenario
  x.respond(NORMAL_BODY)
end
```

Then register it in the `SCENARIOS` list with the expected verdict and (for
positives) the required signal substring(s):

```crystal
Scenario.new(
  "TP_my_scenario",
  ->my_scenario(Exchange),
  expected_vulnerable: true,
  required_signal_substrings: ["timing_anomaly"],
)
```

## Limitations

- The mock backends emulate the externally observable behavior of vulnerable
  proxy/backend chains rather than performing actual HTTP desync. Good
  enough to validate detection-pipeline behavior; not a substitute for
  testing against real proxy software — for that, see the real socket-level
  desync lab in [`desync/`](desync/README.md).
- Backends that are slow for every request with a body take over a second per
  payload, so those scenarios set the runtime of the whole run (about 50 s).

# bench.cr

Runs the default check set (`smugglex --json --timeout 3 <url>`) and asserts
per target which check types must be reported, which must not be, and the
maximum number of connections. smugglex sends one request per connection, so
that is the request count. Only `cl-0` and `0-cl` reuse connections: they send up to
two requests on each one after the baseline.

| Target | What it is | Must report | Must not report |
|---|---|---|---|
| `plain` | Single server | | anything |
| `plain_50ms` | Same, 50 ms latency | | anything |
| `plain_200kb` | Same, 200 KB page | | anything |
| `cl_only` | Single server that ignores `Transfer-Encoding` | | anything |
| `waf_ban` | Answers 403 to everything after 60 requests that carry both framing headers | | anything |
| `waf_tarpit` | Never answers a request that carries both framing headers | | anything |
| `h2c_native` | Single server that supports h2c itself | *(note `h2c_upgrade_accepted`)* | anything |
| `h2c_101` | Answers 101 to `Upgrade: h2c`, then nothing | *(note `h2c_101_without_tunnel`)* | anything |
| `header_strict` | Single server that rejects whitespace before a colon | *(note `technique_rejected:…`)* | anything |
| `header_lenient` | Single server that ignores that whitespace | | anything |
| `h2c_tunnel` | Front-end that forwards `Upgrade: h2c` to an h2c back-end | `h2c` | `cl-te`, `te-cl`, `te-te`, `cl-edge` |
| `h2c_tls` | Same, behind TLS | `h2c` | |
| `clte` | CL front-end → TE back-end | `cl-te` | `te-cl` |
| `tecl` | TE front-end → CL back-end | `te-cl` | `cl-te` |
| `clte_obf` | CL.TE, but only via `Transfer-Encoding : chunked` | `cl-te` | `te-cl` |
| `clte_obf_fast` | Same, and the back-end gives up with a fast 400 after 0.5 s | `cl-te` | `te-cl` |
| `h2_hang` | TLS HTTP/2 downgrade that stalls when the declared body is missing | `h2-downgrade` | |
| `h2_504` | Same, with a 504 after 2 s | `h2-downgrade` | |
| `header_hv` | Front-end that takes `Host :` for an unknown header → back-end that reads it as `Host` | `parser-discrepancy` | |
| `header_vh` | The other way around | `parser-discrepancy` | |
| `cl0_clean` | Single server | | anything |
| `cl0_chain` | CL front-end → back-end that ignores all bodies | `cl-0` *(signal `cl0_parsed_by_back_end`)* | |
| `cl0_single` | Single server that ignores all bodies | `cl-0` *(signal `cl0_parsed_by_front_end`)* | |
| `zerocl_clean` | Single server | *(note `zero_cl_no_early_response:get`)* | anything |
| `zerocl_cl0` | Same chain as `cl0_chain`, scanned with `0-cl` | | anything |
| `zerocl_chain` | Front-end that misses `Content-Length : N` → back-end that reads it, but answers before the body | `0-cl` *(signal `early_response_before_body`)* | |

The chains are real: the front-end parses, frames and forwards each request over
one pooled upstream connection, and answers 504 after 2 s without a response.
The TLS targets are scanned with `-k`. They, the `header_*`, the `cl0_*` and the
`zerocl_*` targets are scanned with only the check they are about (`-c h2-downgrade`,
`-c h2c`, `-c parser-discrepancy`, `-c cl-0` or `-c 0-cl`). A *note* is a diagnostic that has to be in the
report: it shows that the target was clean for the right reason.

## Reading the table

```
Target         Conns   Max Unique      Body   Secs  Verdict Detail
clte              28    70     15   24.4KiB    8.2  PASS
    found cl-te (payload 0): status_504, timing_anomaly:250.2x, extreme_timing, direction:CL.TE, aligned_control_fast:3/3, delay_vs_control:1998ms
    note  te-cl: skipped:cl_te_confirmed
    note  te-te: skipped:cl_te_confirmed
    note  cl-edge: skipped_payloads:cl_te_confirmed=25
```

| Column | Meaning |
|---|---|
| `Conns` / `Max` | Connections the scan opened, and its budget |
| `Unique` | Distinct requests among them. The rest are baselines, retries and repeats |
| `Body` | Response body bytes the target sent, i.e. the traffic a scan causes |
| `Secs` | Duration of the scan, with all targets running in parallel |
| `Verdict` | `PASS`, `FAIL`, `ERROR` (see above), or `GAP` |

`GAP` is a target marked `known_gap` that misses its expectations; it is listed
but does not fail the run. Once it passes, the bench says so: remove the mark.
Indented lines list every finding, judged or not, and the diagnostics.

The budgets are the `MAX_CONNS_*` constants at the top of `bench.cr`. Lower them
when the scanner gets cheaper, so that the gain cannot be lost unnoticed.
