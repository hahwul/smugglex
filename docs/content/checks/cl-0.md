+++
title = "CL.0"
description = "Same-connection response-queue detection for CL.0 request smuggling"
+++

In CL.0, the front-end honors `Content-Length`, but the back-end treats the request as if it had no body. The back-end then reads the body as the start of the next request.

The check is opt-in because on a vulnerable target it leaves bytes in a back-end connection that other users may share.

## How It Works

1. smugglex sends an ordinary `GET` for the scanned path. Its answer is the baseline.
2. It sends a setup request whose body is the start of another request. On the same connection, a normal `GET` follows at once. If the follow-up is answered like the baseline, this case is done.
3. If not, smugglex sends the same pair with a blank line between body and follow-up to find out which server read the body as a request.
4. Two more ordinary requests must be answered like the baseline.
5. A control must behave normally: the same setup request with a blank line as its body. Servers skip a blank line in front of a request, even when they ignore `Content-Length`. If one answers it with a `4xx` error instead, and with another one than after the attack, the control has no body at all. The attack must then be reproduced twice, with a control for each.

A clean target costs one request plus two per case. A finding takes about 17.

The body is an unfinished request head for the path `/smugglex-cl0-missing`. Apart from it, only the scanned path is requested. The head uses the method `PROPFIND`, a second `Host` header and an unknown `Expect` value, so that sites with the same page for every path answer it differently too. If the scanned path itself answers `400` or `417`, a plain `GET` is used instead.

### Effect on Other Users

The unfinished head swallows exactly one request: the next one on that back-end connection. smugglex sends its own follow-up right away, on a new connection if the first one was closed. No extra response is left behind, so other users keep getting their own responses.

A small risk remains. If a request of another user arrives first, or the follow-up takes another back-end connection, that user gets one error. If a cache in front of the site ignores `Cache-Control: no-store` in requests, it may also store that error for the scanned path.

## Results

| Who read the body as a request | Result |
|--------------------------------|--------|
| A server behind the front-end | Vulnerable, high confidence |
| The server smugglex is connected to | Vulnerable, medium confidence |
| Not clear | Vulnerable, medium confidence |

In the second case, there is no other server to desync. The server still breaks the HTTP standard, and a web page may be able to use that against the browser of a visitor (client-side desync).

With an unusual `Content-Length` spelling, only the first case is a finding. A server that does not know the spelling is right to see a second request.

## Detection Signals

| Signal | Meaning |
|--------|---------|
| `cl0_response_queue_shift` | The follow-up was not answered like the baseline |
| `cl0_control_matches_baseline` | With a blank line as the body, it was. Some servers, such as gunicorn, reject a blank line in front of a request. For them it is a setup request without a body |
| `cl0_confirmation_runs=2` | Number of times the attack was reproduced |
| `cl0_parsed_by_back_end` | A server behind the front-end read the body as a request |
| `cl0_parsed_by_front_end` | The server smugglex is connected to did |
| `cl0_parser_unknown` | It is not clear which server did |
| `same_connection_followup` | The follow-up used the connection of the setup request |
| `separate_connection_followup` | The front-end had closed it, and the follow-up on a new connection was affected |
| `followup_status_shift:<from>-><to>`, `followup_body_shift:<from>-><to>` | What changed in the answer to the follow-up |

## Diagnostics

| Diagnostic | Meaning |
|------------|---------|
| `cl0_no_confirmed_response_queue_shift` | No case led to a finding |
| `cl0_baseline_no_response` | The ordinary request got no answer, so nothing was tested |
| `cl0_connection_not_reused:<case>` | The follow-up got no answer on the connection of the setup request, for example because the server closed it. This is not a clean result. If the first two cases both end like this, the check stops |
| `cl0_setup_unanswered:<case>` | The setup request got no answer. It counts like the diagnostic above |
| `cl0_length_field_ignored:<case>` | The server does not know this `Content-Length` spelling. This is harmless |
| `cl0_followup_refused:<case>` | The follow-up got `403`, `429`, `503` or no answer, but ordinary requests still work |
| `cl0_not_reproduced:<case>`, `cl0_control_differs:<case>` | The first attack looked like a finding, but the confirmation failed |
| `cl0_sequence_error:<case>:<error>` | The connection failed |
| `cl0_baseline_unstable` | Ordinary requests are answered differently from one time to the next. The check stopped |
| `blocked_or_rate_limited` | Ordinary requests are refused since the check began. The check stopped |

## Tested Cases

| Case | Setup request |
|------|---------------|
| `configured-method` | The method from `--method` |
| `get` | `GET` with a body |
| `space-before-colon` | `Content-Length : N` |
| `folded-line` | `Content-Length` on a continuation line of another header |
| `long-header-name` | A header name that starts with `Content-Length` and is 256 bytes longer, then the real `Content-Length` ([CVE-2021-40346](https://nvd.nist.gov/vuln/detail/CVE-2021-40346)) |

`--max-payloads` limits the number of cases, in this order.

## Run

```bash
smugglex -c cl-0 https://target.com
smugglex -c cl-0 --max-payloads 2 https://target.com
```

Only test systems you are authorized to test.
