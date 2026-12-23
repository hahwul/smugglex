+++
title = "Checks"
description = "HTTP request smuggling checks available in smugglex"
+++

smugglex includes 10 checks for HTTP request smuggling. They look for differences in how front-end and back-end servers interpret HTTP requests.

| Check | Description |
|-------|-------------|
| [CL.TE](/checks/cl-te/) | Content-Length vs Transfer-Encoding |
| [TE.CL](/checks/te-cl/) | Transfer-Encoding vs Content-Length |
| [TE.TE](/checks/te-te/) | Transfer-Encoding obfuscation with two headers |
| [H2C](/checks/h2c/) | HTTP/2 Cleartext smuggling |
| [H2](/checks/h2/) | HTTP/2 protocol smuggling |
| [CL-Edge](/checks/cl-edge/) | Content-Length edge cases |
| [CL.0](/checks/cl-0/) | Opt-in same-connection CL.0 response-queue probe |
| [0.CL](/checks/0-cl/) | Opt-in Expect/body-pause 0.CL response-queue probe |
| `parser-discrepancy` | Opt-in CL/TE control-vs-probe response differential audit |
| `h2-downgrade` | Real HTTP/2 (ALPN `h2`) H2.CL / H2.TE downgrade — HTTPS targets only |

## Run Specific Checks

```bash
smugglex -c cl-te,te-cl https://target.com
```

With no `-c/--checks`, smugglex runs the default set (`cl-te`, `te-cl`, `te-te`, `h2c`, `h2`, `cl-edge`, plus `h2-downgrade` on `https` targets). The opt-in `cl-0`, `0-cl`, and `parser-discrepancy` checks run only when named explicitly.

## HTTP/2 Downgrade

`h2-downgrade` declares a body it never sends and looks for a back-end that waits for it. The first detection signal names what was observed:

| Signal | Meaning |
|--------|---------|
| `h2_cl_stall`, `h2_te_stall` | No response until the timeout |
| `h2_cl_gateway_timeout`, `h2_te_gateway_timeout` | The front-end gave up on the back-end and answered 504 after a delay |
| `h2_cl_request_timeout`, `h2_te_request_timeout` | 408 after a delay |

If the front-end's own back-end timeout is close to `--timeout`, answers can alternate between 504 and silence and the finding is not confirmed. Use a different `--timeout` in that case.

## Detection Method

For timing-based checks, smugglex compares response times with a baseline. A response counts as delayed when it exceeds both 1 second and the baseline threshold. The threshold is the larger of 3× the median baseline time and the slowest baseline time plus 500 ms. A delay can be a sign of desynchronization.

The opt-in `cl-0` check uses a different signal: it sends a setup request and a normal follow-up over the same connection, verifies the control sequence against a fresh baseline, and requires the response-queue shift to reproduce.

The opt-in `0-cl` check uses an `Expect: 100-continue` two-phase exchange and rejects deadlock-only results; it requires an early response plus a reproducible post-body queue change.
