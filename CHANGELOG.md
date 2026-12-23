# Changelog

All notable changes to this project are documented here.
The format is based on [Keep a Changelog](https://keepachangelog.com/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## 0.5.0

A default scan of a clean target now sends about 120 requests instead of about 400, measured on a local test server. If you parse the reports or the exit code, read the entries marked **Breaking** first.

### Added
- `--thorough` sends the full payload corpus, adds the `h2` check and keeps testing a direction that is already confirmed. Without it, a scan sends a core set of techniques (#207).
- Scans stop when the target starts to block or rate limit them. The report marks the interrupted check with `blocked_or_rate_limited` and lists the remaining ones as skipped (#207, #208).
- `h2c` follows an accepted upgrade into the HTTP/2 connection behind it, and reports a finding only if a request inside the tunnel is answered (#207).
- `cl-0` tests for the HAProxy header name overflow CVE-2021-40346 with the new case `long-header-name`, which costs two more requests (#211).
- `cl-0` finds back-ends that reject a blank line in front of a request, such as gunicorn (#211).
- With `--thorough`, `cl-te` also looks for obfuscated `Transfer-Encoding` headers that only show in the answer to the next request. That finds chains whose back-end answers before it reads the body, for up to 80 more requests (#211).
- The diagnostic `second_request_unconfirmed` marks a `cl-te` check that saw a later request change once but could not repeat it. This happens behind front-ends with one connection pool per thread (#211).

### Changed
- **Breaking:** `cl-te` and `te-cl` findings now name the actual desync direction. The two checks used to send each other's timing probe, so results can move from one label to the other (#207).
- **Breaking:** A scan that the target blocked exits with `2` instead of `0` if nothing was found. In a batch, one blocked target is enough (#210).
- **Breaking:** `h2` is no longer in the default set and runs when named or with `--thorough`. `h2-downgrade` still runs by default on https targets (#207).
- **Breaking:** Unknown names in `--checks` or `--exploit`, invalid `--exploit-ports` and malformed `-H` headers are usage errors (exit code `2`), even next to valid ones (#144).
- `parser-discrepancy` compares answers to masked header lines instead of waiting for timeouts. It finds headers that one server reads and the next one misses, with medium confidence, because a disagreement alone does not prove smuggling. The old timeout-based audit runs with `--thorough` (#208).
- `cl-0` finds real front-end/back-end chains, which it used to report as clean, and tells them (high confidence) from a single server that ignores request bodies (medium). Its probes no longer leave a surplus response on a connection that other users share (#208).
- `0-cl` finds back-ends that answer before they read the request body. Its old probes missed such chains and could mix up other users' responses. The result depends on the path, so try a static file or a redirect (#209).
- Once `cl-te` or `te-cl` is confirmed, probes that would leave bytes on a shared back-end connection are held back and listed as `skipped:` or `skipped_payloads:` diagnostics (#207).
- `localhost-access` and `path-fuzz` need a finding other than `parser-discrepancy`, `cl-0` or `0-cl`, because their payloads do not work on those (#208, #209).
- `cl-te`, `te-cl` and `te-te` findings whose probe got no answer before `--timeout` have medium instead of low confidence if all three control requests were answered. Behind a real proxy that is the usual case (#211).
- `h2-downgrade` connects through `--proxy` like the other checks. It used to go directly to the target (#178).
- `--json` also applies to `--help`, startup errors and input errors (#144).
- Redesigned the docs site and landing page, with fixes for search, mobile navigation and contrast (#194, #195, #196, #197, #198, #199, #206).
- Removed `openssl` from the runtime Docker image, and updated dependencies and CI actions (#159).

### Removed
- Library: `http::expect_continue_sequence` with its types, `SmugglexError::UrlParse`, `output::save_results_to_file`, `payloads::contains_te_header_pattern`, and the exploit functions without `_with_authority` in their name. `cli::unknown_check_names` and `cli::has_any_known_check` take one argument less (#164, #209).

### Fixed
- Fewer false positives: targets that only react to the `Transfer-Encoding` header, answer ordinary requests with 5xx, or are slow or flaky to connect to are no longer reported (#146, #172, #180, #205, #207).
- Retries confirm a finding only if they show the same signal as the first detection, and the control request keeps all headers and changes only the framing (#162, #172, #207).
- `cl-te` finds chains that only corrupt the next request even if the application answers every method alike (#211).
- Fewer missed findings: a failed baseline request, a network error between probes or a fast `504` no longer hides a vulnerability (#172, #180, #204).
- Headers and cookies given by the user are sent with baseline and follow-up requests too, so routes behind a login are compared with themselves (#207).
- The `reveal` exploit reports a `Host` or `Connection` header that the front-end rewrote (#162).
- Truncated, oversized or badly chunked responses are no longer read as complete, and proxy tunnels keep bytes that arrive right after the `CONNECT` answer (#145).
- IPv6 targets and proxies are written correctly in requests, and `--raw-request` rejects files without a valid request line or header end (#145).
- Fixed a crash on a short HTTP/2 HEADERS frame with the PRIORITY flag (#207).
- `-o` never overwrites a file that happens to have the name of its temporary file, and creates reports with mode `0600` on Unix (#179).

## 0.4.0

### Added
- Opt-in parser-discrepancy, CL.0, and 0.CL checks: same-connection response-queue and framing-control audits that require reproducible desync signals and expose diagnostics suitable for JSON output (#141).
- Second-request desync detection for CL.TE/TE.CL/TE.TE: plants a TE payload and probes fresh follow-up requests for structural divergence from the baseline (reproduced across two plant+probe sequences), catching smuggling where the attack response is a clean `200` and only the *next* request on the shared connection is corrupted. Surfaced via the `second_request_desync` signal (#108).
- HTTP/2 → HTTP/1.1 downgrade smuggling detection (H2.CL / H2.TE).
- Exploit modes: `smuggle` (solve CL.TE/TE.CL targets), `capture` (recover queued responses via single-connection pipelining), and `reveal` (surface front-end-injected headers by reflecting a front-end-rewritten follow-up request), with escalation through TE obfuscations. Driven by `--exploit`, `--smuggle-request`, `--reveal-endpoint`, and `--reveal-param`; each fires directly without prior detection (#109).
- TLS: `-k`/`--insecure` to skip certificate verification and `--cacert <FILE>` to trust a custom CA (#112, #121).
- Crystal test lab (`lab/`) with real socket-level desync scenarios and a true/false-positive harness guarding against 5xx overload, attack-response status differences, and non-recurring transients (#108).

### Changed
- Refactored TLS plumbing into a single `build_config` plus a shared `load_ca_roots`; the HTTP/2 config is built and cached once so `--cacert` is no longer re-parsed per probe, `--insecure` warns when `--cacert` is also supplied (`-k` wins), and config getters fall back to a default instead of panicking (#121).
- Replaced the archived `rustls-pemfile` crate with `rustls-pki-types`' built-in PEM parsing for `--cacert` (#116).
- Extracted helpers and removed duplication in `scanner`/`main` for readability (#136).
- Redesigned the docs site (ink-serpent branding, flattened landing page) (#125, #140).
- Updated dependencies (tokio, rustls, indicatif, webpki-roots, rustls-pki-types, chrono) and CI/toolchain actions.

### Fixed
- Bound HTTP/1.x response and proxy CONNECT reads to prevent memory exhaustion on oversized/malicious responses (#139).
- `--insecure`/`-k` now advertises the crypto provider's full set of signature schemes (including ECDSA P-521, previously omitted), so such certificates are reachable in insecure mode instead of failing the handshake before verification (#114).
- Preserve virtual hosts and correct HTTP response framing (#143).
- Corrected detection false positives, the CLI/JSON contract, and TE-obfuscation wire bytes (#142).
- Round-based audit: scanner robustness fixes, proxy/reveal/IPv6-TLS handling, and unreachable-target/exploit/export edge cases (#132, #133, #134).

## 0.3.0

### Added
- `--raw-request <FILE>` to replay a captured raw HTTP request (e.g. a Burp Suite export) as the scan template, with `--raw-request-proto <http|https>` to choose the scheme.
- `--json` shorthand flag plus machine-friendly output: stdout emits only valid JSON, and batch / multi-target / stdin scans produce a single envelope with `results[]` and a rich `summary`.
- Meaningful exit codes for CI and agent workflows: `0` = no vulnerabilities, `1` = vulnerability found, `2` = usage/input error.
- `--delay` rate limiting is now applied to the exploit modules as well.
- Actionable hints in error messages and overwrite warnings when exporting files.

### Changed
- Reworked detection into a multi-signal false-positive reduction pipeline: robust baseline statistics, retry-based confirmation, differential control comparison, post-attack follow-up divergence, and variance-aware confidence (plus a lab harness).
- Internal refactor: split `payloads.rs` and `exploit.rs` into per-technique submodules, extracted output/reporting into its own module, and added public-API doc comments.
- CI: enabled clippy and rustfmt checks, added codecov coverage thresholds, and expanded test coverage.
- Updated dependencies (tokio, rustls, clap, serde_json, webpki-roots) and toolchain / CI actions.

### Fixed
- `--raw-request`: preserve the request-target verbatim (origin- and absolute-form), merge `-H` headers, warn on `--method` override, report the real request-target instead of the CONNECT root, and error on bad port / non-HTTP input.

## 0.2.0

### Added
- Proxy fingerprinting and mutation-based fuzzing.

### Changed
- Performance and general code improvements; dependency updates and Dependabot configuration.

## 0.1.0

- Initial release.

[0.5.0]: https://github.com/hahwul/smugglex/releases/tag/v0.5.0
[0.4.0]: https://github.com/hahwul/smugglex/releases/tag/v0.4.0
[0.3.0]: https://github.com/hahwul/smugglex/releases/tag/v0.3.0
[0.2.0]: https://github.com/hahwul/smugglex/releases/tag/v0.2.0
[0.1.0]: https://github.com/hahwul/smugglex/releases/tag/0.1.0
