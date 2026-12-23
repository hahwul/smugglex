+++
title = "Parser Discrepancy"
description = "Headers that one of two servers reads and the other misses"
+++

Request smuggling starts with two servers that read the same header differently. This check looks for that disagreement itself, before any request is smuggled. It is opt-in and follows the idea of PortSwigger's [HTTP/1.1 must die](https://portswigger.net/research/http1-must-die).

## How It Works

smugglex sends a header line that a server objects to when it reads it, like a second, invalid `Host`. It then masks the line, for example as `Host : foo/bar`, and compares four answers:

| Request | Header line | Shows the answer when |
|---------|-------------|-----------------------|
| Plain | `Host: foo/bar` | the header is read |
| Misspelled | `Xost: foo/bar` | the header is missed |
| Masked | `Host : foo/bar` | the question |
| Masked and misspelled | `Xost : foo/bar` | the mask alone does something |

A single server either reads the masked header or misses it, so its answer equals one of the first two. A third answer means that two parsers disagreed. The mask itself must change nothing: the masked and misspelled request has to be answered like the misspelled one.

Answers are compared by status line, `Server` header and content type, never by body or timing. A finding has to reproduce in three more rounds of all four requests.

No request has a body or declares one, so nothing is left behind on a connection that other users share. For `GET` and `HEAD`, each request gets its own `smugglex` query parameter, so that no error page ends up in a cache.

## Tested Headers

| Name | Header line |
|------|-------------|
| `extra-host` | An invalid `Host: foo/bar` next to the real one |
| `extra-content-length` | `Content-Length: Z` next to `Content-Length: 0` |
| `only-host` | The only `Host` of the request, with its valid value |

| Technique | Example |
|-----------|---------|
| `space-before-colon` | `Host : value` |
| `tab-before-colon` | `Host<tab>: value` |
| `folded-value` | `Host:`, with the value on the next line behind a space |
| `leading-space` | A space before `Host`, behind an unknown header |
| `connection-listed` | `Connection: close, Host`; only with `only-host` |

A technique that the target rejects with the first header is not tried with the others. A server without a finding gets about 10 to 25 requests.

## Results

A finding has medium confidence. It proves that two parsers disagree about a header, not that requests can be smuggled. Whether they can depends on what the servers do with `Content-Length` and `Transfer-Encoding` masked in the same way. Check that by hand.

| Signal | Meaning |
|--------|---------|
| `header_visibility_mismatch` | The masked header was treated neither as read nor as missed |
| `canary:<name>`, `technique:<name>` | The header and the technique, see above |
| `plain:<answer>`, `misspelled:<answer>`, `masked:<answer>`, `masked_misspelled:<answer>` | Status, `Server` and content type of the four answers |
| `direction_hint:H-V` | Probably hidden from the front-end and visible to the back-end |
| `direction_hint:V-H` | Probably visible to the front-end and hidden from the back-end |
| `another_server_answered` | The masked header was objected to by another `Server` than the plain or missing one |
| `reproduced:3/3` | Rounds in which all four answers stayed the same |

The direction is an inference, not a measurement. It assumes that the front-end answers a request it objects to itself. A front-end that passes such requests on can turn it around.

## Diagnostics

| Diagnostic | Meaning |
|------------|---------|
| `technique_rejected:<technique>=<status>` | The target rejects or treats differently any header masked like this, so the technique tells nothing |
| `refused:<name>/<technique>=<status>` | The answer looks like a filter or an overload (`403`, `406`, `408`, `429`, `503`, `504`, a WAF header, or no answer), so it does not count |
| `one_server_explains:<name>/<technique>` | A single server can give this answer, too |
| `not_reproduced:<name>/<technique>` | The answers changed when the requests were repeated |
| `control_unusable:<name>=<status>` | The plain or misspelled request got an answer that nothing can be compared with |
| `ordinary_request_refused:<status>` | The target refuses even an ordinary request. The check did not run |
| `early_termination:unstable_answers` | Two results did not reproduce, so the check stopped |
| `early_termination:timeouts` | Two requests ran into the timeout, so the check stopped. Ordinary requests are still answered |

`blocked_or_rate_limited`, `target_state_changed` and `parser_baseline_no_response` are explained in [Output](/usage/output/#diagnostics).

## Limits

- A front-end that replaces the back-end's error pages and `Server` header can hide a disagreement.
- Servers that repair or reject every masked header are clean, even if they disagree about something this check does not send.
- A filter that answers masked headers with an unusual status and only for known header names can look like a second parser.

## Framing Audit

With `--thorough`, the check also sends a sample of the CL.TE, TE.CL, TE.TE and CL-Edge payloads and compares them with control requests whose framing is unambiguous. Only a timeout that reproduces while the control is answered becomes a finding, with the signal `parser_discrepancy_timeout`. Other differences are listed as `observed_differential:<case>:<difference>`. The dedicated checks cover the same payloads more thoroughly.

## Run

```bash
smugglex -c parser-discrepancy https://target.com
```
