+++
title = "0.CL"
description = "Early-response detection for 0.CL request smuggling"
+++

In 0.CL, the front-end treats a request as if it had no body, but the back-end honors its `Content-Length`. The back-end then takes the start of the next request for the missing body.

Usually the two servers just wait for each other, and nothing can be smuggled. The desync becomes usable when the back-end answers before it reads the body, for example with a static file, a redirect or an error page. The check looks for exactly that. It is opt-in because on a vulnerable target it leaves a back-end connection waiting for 4 bytes, and other users may share that connection.

## How It Works

1. smugglex sends an ordinary `GET` for the scanned path. Its answer is the baseline.
2. It sends the head of a setup request that announces 4 bytes of body, and holds the body back.
3. It waits up to 500 ms (or 3× the baseline time) for an answer. Most servers wait for the body and do not answer yet.
4. In both cases, smugglex then sends the body, two blank lines, and a normal `GET` on the same connection. A server that knows about the body reads the blank lines as the body. One that does not skips them. Both answer the `GET` like the baseline. In a 0.CL chain, the front-end skips the blank lines, and the back-end cuts the first 4 bytes, `GET `, off the next request. What is left is not a valid request.
5. If the answer differs, a control must behave normally: the same requests, but with a length of `0`. The attack must then be reproduced twice, with a control for each. This time, the setup request has to be answered while the body is held back.
6. Two more ordinary requests must be answered like the baseline.

A clean target costs one request plus two per case. A finding takes about 15.

Only the scanned path is requested, and no body contains a request.

### Choosing a Path

The result depends on the path, because the back-end has to answer it without reading the body. If the report shows `zero_cl_no_early_response` for all cases, try a static file or a path that redirects. A path that answers `400` cannot be tested, because a request without its start gets the same answer.

### Effect on Other Users

On a vulnerable target, the back-end connection takes 4 bytes from the next request. smugglex sends its own follow-up right away, on a new connection if the first one was closed. No extra response is left behind, so other users keep getting their own responses.

A small risk remains. If a request of another user arrives first, or the follow-up takes another back-end connection, that user gets one error.

## Detection Signals

A finding always has high confidence.

| Signal | Meaning |
|--------|---------|
| `early_response_before_body` | The setup request was answered while its body was held back |
| `zero_cl_response_queue_shift` | The follow-up was not answered like the baseline |
| `zero_cl_control_matches_baseline` | With a length of `0`, it was |
| `zero_cl_confirmation_runs=2` | Number of times the attack was reproduced |
| `same_connection_followup` | The follow-up used the connection of the setup request |
| `separate_connection_followup` | The front-end had closed it, and the follow-up on a new connection was affected |
| `followup_status_shift:<from>-><to>`, `followup_body_shift:<from>-><to>` | What changed in the answer to the follow-up |

## Diagnostics

| Diagnostic | Meaning |
|------------|---------|
| `zero_cl_no_confirmed_response_queue_shift` | No case led to a finding |
| `zero_cl_baseline_no_response` | The ordinary request got no answer, so nothing was tested |
| `zero_cl_baseline_is_400` | The path answers `400`, so a finding is unlikely to be noticed. Try another path |
| `zero_cl_no_early_response:<case>` | The server waited for the body, as it should |
| `zero_cl_setup_unanswered:<case>` | The setup request got no answer even after its body. The route may be slow, or two servers wait for each other. That can be 0.CL without an early answer, but it is no proof. Try another path |
| `zero_cl_connection_not_reused:<case>` | The server closed the connection after the setup request. This is not a clean result |
| `zero_cl_blank_lines_rejected` | The server does not accept blank lines in front of a request, so the check cannot test it and stopped. Servers written in Go behave like this |
| `zero_cl_followup_refused:<case>` | The follow-up got `403`, `429`, `503` or no answer, but ordinary requests still work |
| `zero_cl_not_reproduced:<case>`, `zero_cl_control_differs:<case>` | The first attack looked like a finding, but the confirmation failed |
| `zero_cl_sequence_error:<case>:<error>` | The connection failed |
| `zero_cl_baseline_unstable` | Ordinary requests are answered differently from one time to the next. The check stopped |
| `blocked_or_rate_limited` | Ordinary requests are refused since the check began. The check stopped |

## Tested Cases

| Case | Setup request |
|------|---------------|
| `get` | `GET` with a body |
| `expect` | The method from `--method`, with `Expect: 100-continue` |
| `space-before-colon` | `GET` with `Content-Length : N` |
| `obfuscated-expect` | The method from `--method`, with `Expect: y 100-continue` |
| `folded-line` | `GET` with `Content-Length` on a continuation line of another header |

`--max-payloads` limits the number of cases, in this order.

## Usage

```bash
smugglex --checks 0-cl https://target.example/logo.png
```
