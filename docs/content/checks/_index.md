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
| [H2C](/checks/h2c/) | HTTP/2 tunnel past the front-end through a forwarded `Upgrade: h2c` |
| [H2](/checks/h2/) | HTTP/2 syntax in HTTP/1.1 requests; only when named or with `--thorough` |
| [CL-Edge](/checks/cl-edge/) | Content-Length edge cases |
| [CL.0](/checks/cl-0/) | Opt-in same-connection CL.0 response-queue probe |
| [0.CL](/checks/0-cl/) | Opt-in probe for back-ends that answer early and take the body from the next request |
| [Parser Discrepancy](/checks/parser-discrepancy/) | Opt-in search for headers that one of two servers reads and the other misses |
| `h2-downgrade` | Real HTTP/2 (ALPN `h2`) H2.CL / H2.TE downgrade — HTTPS targets only |

## Run Specific Checks

```bash
smugglex -c cl-te,te-cl https://target.com
```

With no `-c/--checks`, smugglex runs the default set (`cl-te`, `te-cl`, `te-te`, `h2c`, `cl-edge`, plus `h2-downgrade` on `https` targets). `--thorough` adds `h2`. The opt-in `cl-0`, `0-cl`, and `parser-discrepancy` checks run only when named explicitly.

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

The `h2c` check does not use timing. It reports a target only after a request was answered over HTTP/2 behind an accepted upgrade. See [H2C](/checks/h2c/).

The opt-in `parser-discrepancy` check compares answers to masked headers and does not use timing either. See [Parser Discrepancy](/checks/parser-discrepancy/).

The opt-in `cl-0` check uses a different signal: it sends a setup request and a normal follow-up over the same connection, verifies the control sequence against a fresh baseline, and requires the response-queue shift to reproduce.

The opt-in `0-cl` check holds back a request body. If the server answers without it, the check sends the body and a normal request, and looks for a back-end that takes the body from the start of that request. A deadlock alone is no finding. See [0.CL](/checks/0-cl/).
