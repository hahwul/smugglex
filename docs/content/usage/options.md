+++
title = "Options"
description = "smugglex command-line options and defaults"
+++

## Target

| Option | Description |
|--------|-------------|
| `<URLs>` | Target URLs (positional, supports multiple) |
| stdin | Pipe URLs from other tools |

## Request

| Option | Default | Description |
|--------|---------|-------------|
| `-m, --method` | POST | HTTP method |
| `-t, --timeout` | 10 | Socket timeout in seconds |
| `-H, --header` | | Custom header (repeatable), also sent with baseline and follow-up requests |
| `--vhost` | | Virtual host for Host header |
| `--raw-request` | | Read a raw HTTP request from a file and use it as the request template |
| `--raw-request-proto` | https | Scheme for `--raw-request` when the request line is origin-form (`http` or `https`) |
| `--cookies` | | Fetch and append cookies from the initial request |
| `-d, --delay` | 0 | Delay between requests in milliseconds |
| `-j, --concurrency` | 1 | Number of URLs to scan concurrently. The next URL starts as soon as one finishes; the report keeps the input order |
| `-x, --proxy` | | HTTP or HTTPS proxy URL for CONNECT tunneling, e.g. `http://127.0.0.1:8080` (SOCKS is not supported) |

## Detection

| Option | Default | Description |
|--------|---------|-------------|
| `-c, --checks` | default set | Checks to run (comma-separated) |
| `-1, --exit-first` | | Stop after first vulnerability |
| `--fingerprint` | | Enable proxy fingerprinting |
| `--fuzz` | | Enable mutation-based fuzzing |
| `--fuzz-seed` | 42 | Mutation seed for reproducibility |
| `--thorough` | | Send the full payload corpus instead of the core technique set, add the `h2` check, and keep testing a direction that is already confirmed |
| `--max-payloads` | | Maximum payloads to test per check type |
| `--baseline-count` | 3 | Number of baseline requests for timing measurement, sent once per target and shared by its checks |

Available checks: `cl-te`, `te-cl`, `te-te`, `h2c`, `h2`, `cl-edge`, `cl-0`, `0-cl`, `parser-discrepancy`, `h2-downgrade`

With no `--checks`, smugglex runs the default set: `cl-te`, `te-cl`, `te-te`, `h2c`, `cl-edge` (plus `h2-downgrade` on `https` targets). `h2` runs only when named or with `--thorough`. The stateful/differential checks (`cl-0`, `0-cl`, `parser-discrepancy`) are opt-in and run only when named explicitly.

By default, `cl-te`, `te-cl` and `te-te` send a core set with one technique per distinct parser behavior. `--thorough` sends every known variation, almost five times as many payloads for these checks. It also adds four upgrade variants to `h2c` and the framing audit to `parser-discrepancy`. The other checks always send all their payloads. `--fuzz` and `--max-payloads` apply to whichever set is active. `te-te` tests the CL.TE direction before the TE.CL direction, so a low `--max-payloads` can leave the second direction untested.

`cl-te` always runs first, also with `--fingerprint`. Once `cl-te` or `te-cl` finds a vulnerability, later checks leave out payloads that would only prove the same direction again. `--thorough` sends those too, so that the report lists every technique that works. Payloads that would corrupt other users' requests on that target are always left out.

The checks of one target share what they learn. If the target starts blocking or rate limiting the scan, smugglex stops and marks the remaining checks as skipped. The report lists everything that was left out under `diagnostics`, see [Output](/usage/output/#diagnostics).

`cl-0` is an opt-in same-connection response-queue probe. It requires a control sequence and repeated response shift before reporting a finding.

`0-cl` is opt-in. It holds back a request body and needs a path that the server answers without waiting for it, such as a static file or a redirect. A deadlock alone is recorded as a diagnostic. See [0.CL](/checks/0-cl/).

`h2-downgrade` speaks real HTTP/2 (ALPN `h2`) to detect H2.CL / H2.TE and only runs on `https` targets. When `--proxy` is set, the HTTP/2 connection uses the same CONNECT tunnel as the HTTP/1.x checks.

`parser-discrepancy` is opt-in. It looks for a header that one of two servers reads and the other misses, and needs no timeouts for it. `--thorough` adds an audit that compares a sample of CL/TE payloads with unambiguous control requests. It reports only repeatable timeouts and records other differences in the JSON diagnostics. `--max-payloads` limits both together, masked headers first. See [Parser Discrepancy](/checks/parser-discrepancy/).

## Output

| Option | Default | Description |
|--------|---------|-------------|
| `-o, --output` | | Save results to a file |
| `-f, --format` | plain | Choose `plain` or `json` output |
| `--json` | | Shorthand for `--format json` (takes precedence over `-f`) |
| `-V, --verbose` | | Enable detailed logging |
| `-q, --quiet` | | Quiet mode (only show vulnerabilities) |
| `--export-payloads` | | Export vulnerable payloads to directory |
| `--no-color` | | Disable colored output |

## Exploitation

| Option | Default | Description |
|--------|---------|-------------|
| `-e, --exploit` | | Exploit types (comma-separated) |
| `--exploit-ports` | 22,80,443,8080,3306 | Ports to test (localhost-access) |
| `--exploit-wordlist` | | Wordlist for path-fuzz |
| `--smuggle-request` | | Inner request for smuggle/capture |
| `--reveal-endpoint` | scanned path | Reflecting endpoint for reveal |
| `--reveal-param` | q | Reflected form parameter for reveal |

Available exploits: `localhost-access`, `path-fuzz`, `smuggle`, `capture`, `reveal`

## TLS

| Option | Default | Description |
|--------|---------|-------------|
| `-k, --insecure` | | Skip TLS certificate verification (allow self-signed certificates) |
| `--cacert` | | Custom CA certificate file (PEM format) for self-signed/internal certificates |

## Examples

```bash
# Full scan with fingerprinting and fuzzing
smugglex --fingerprint --fuzz https://target.com

# Custom headers and timeout
smugglex -H "Authorization: Bearer token" -t 15 https://target.com

# Replay a captured request (e.g. exported from Burp Suite) as the template.
# Method, request-target, Host and headers (cookies, auth, ...) are reused;
# the target is taken from the Host header. The request-target is sent verbatim
# — dot-segments, matrix params and '#' are preserved, not normalized — for both
# origin-form (POST /path ...) and absolute-form (GET http://...) request lines,
# so path-based payloads survive. The body is replaced by the generated smuggling
# payloads, and Content-Length / Transfer-Encoding are managed by smugglex.
smugglex --raw-request request.txt

# Same, but the captured request targets a plain-HTTP service
smugglex --raw-request request.txt --raw-request-proto http

# -H is additive on top of the captured headers (e.g. add a collaborator marker)
smugglex --raw-request request.txt -H "X-Collab: abcd.oastify.com"

# Route through a proxy (e.g., Burp Suite)
smugglex -x http://127.0.0.1:8080 https://target.com

# Every known obfuscation variant
smugglex --thorough https://target.com

# Quick scan with limited payloads
smugglex --max-payloads 10 https://target.com

# Quiet mode — only show vulnerabilities
smugglex -q https://target.com

# Adjust baseline measurements for noisy networks
smugglex --baseline-count 5 https://target.com

# Exploit with custom ports
smugglex -e localhost-access --exploit-ports 80,8080,9090 https://target.com
```
