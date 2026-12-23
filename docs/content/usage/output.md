+++
title = "Output"
description = "Plain text and JSON report formats in smugglex"
+++

## Plain Text

smugglex defaults to plain text. Timestamped log lines (`INF`, `WRN`, and `ERR`) show progress, and smugglex prints the details of each finding separately.

```bash
smugglex https://target.com
```

```
09:15AM WRN smuggling found 1 vulnerability(ies)

=== CL.TE Vulnerability Details ===
Status: VULNERABLE (Confidence: High)
Payload Index: 3
Attack Response: 200
Timing: Normal: 45ms, Attack: 5023ms
Signals: timing-anomaly
HTTP Raw Request:
────────────────────────────────────────────────────────────
POST / HTTP/1.1
...
────────────────────────────────────────────────────────────
```

When nothing is found, smugglex logs `smuggling found 0 vulnerabilities`. If the target blocked the scan, it logs a warning that the scan is incomplete instead.

## JSON (Machine Readable)

Use `-f json` or `--json` for a JSON report.

```bash
smugglex --json https://target.com
# or the equivalent:
smugglex -f json https://target.com
```

In JSON mode, stdout contains only the JSON report. Every report has a `results` array and a `summary` object, even for a single target.

| Exit code | Meaning |
|-----------|---------|
| `0` | Scan completed, no vulnerabilities found |
| `1` | At least one vulnerability found |
| `2` | No vulnerability found, but there was a usage, input, scan, or report write error, or a target [blocked the scan](#diagnostics) |

```json
{
  "smugglex_version": "0.5.0",
  "timestamp": "...",
  "results": [
    { "target": "...", "checks": [...] },
    { "target": "...", "checks": [], "error": "URL parse error: ..." },
    ...
  ],
  "summary": {
    "total_targets": 12,
    "vulnerable_targets": 3,
    "total_checks": 84,
    "vulnerable_checks": 5
  }
}
```

### Diagnostics

A check without a finding is not always a clean result. The `diagnostics` array of each check says what was left out:

| Diagnostic | Meaning |
|------------|---------|
| `blocked_or_rate_limited` | The target stopped answering ordinary requests as before while this check was running. The check is incomplete |
| `skipped:blocked_or_rate_limited` | The check did not run because an earlier one was blocked |
| `skipped:cl_te_confirmed`, `skipped:te_cl_confirmed` | The check did not run because all its payloads would repeat a confirmed finding or corrupt other users' requests |
| `skipped_payloads:cl_te_confirmed=N`, `skipped_payloads:te_cl_confirmed=N` | `N` payloads were left out for the same reason |
| `early_termination:header_reactive_stall` | The target stalls on the `Transfer-Encoding` header itself, so the check stopped sending payloads with that header |
| `skipped_payloads:header_reactive=N` | `N` payloads were left out because their `Transfer-Encoding` line already stalled that way in an earlier check |
| `skipped:header_reactive` | The check did not run because that applies to all its payloads |
| `target_state_changed` | The target's answers changed during the second-request probe of `cl-te`, with or without a planted byte, or during `parser-discrepancy`. The check is incomplete. A vulnerable front-end with several back-end connection pools can cause it as well |
| `second_request_unconfirmed` | A request after the planted bytes of `cl-te` was answered differently, but not when the probe was repeated. The target may be vulnerable with several back-end connection pools, so scan it again |
| `parser_baseline_no_response` | `parser-discrepancy` got no answer to an ordinary request |
| `cl0_connection_not_reused:<case>` | The server did not answer a second request on the same connection, so `cl-0` could not test this case properly |
| `cl0_baseline_unstable`, `zero_cl_baseline_unstable` | Ordinary requests are answered differently from one time to the next, so `cl-0` or `0-cl` stopped |
| `zero_cl_no_early_response:<case>` | The server waited for the request body, so `0-cl` had nothing to test in this case. Another path may answer earlier |

The pages of the [checks](/checks/) list the diagnostics that only one check uses.

A skipped check has the `normal_status` value `SKIPPED`.

smugglex suspects a block after five refused probes in a row: the same `403`, `429` or `503`, or a failed connection. It then repeats an ordinary request, twice if needed. Only when that is not answered as before either does the scan of this target stop. Findings made before the block stay in the report. Without any finding, the exit code is `2`, because the target was not fully tested. This also holds if only one of several targets blocked its scan.

Use `-o` to save a copy of the report to a file.

```bash
smugglex --json -o report.json https://target.com
```

## Export Payloads

Save vulnerable payloads as raw HTTP requests for manual verification.

```bash
smugglex --export-payloads ./payloads https://target.com
```

Each file contains one raw HTTP request. File names follow the pattern `<proto>_<host>_<check>_<index>.txt`. One example is `payloads/https_target_com_cl-te_3.txt`.
