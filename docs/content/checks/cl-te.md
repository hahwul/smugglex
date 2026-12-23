+++
title = "CL.TE"
description = "Content-Length vs Transfer-Encoding desynchronization"
+++

The front-end uses `Content-Length`, the back-end uses `Transfer-Encoding: chunked`. The front-end forwards the full body based on Content-Length, but the back-end only reads up to the chunk terminator, leaving the rest in the buffer.

## How It Works

```
POST / HTTP/1.1
Content-Length: 13
Transfer-Encoding: chunked

0

SMUGGLED
```

The front-end sends all 13 bytes. The back-end reads `0\r\n\r\n` (chunk end) and treats `SMUGGLED` as the start of the next request.

## Detection

smugglex sends a request whose body is incomplete only for a server that reads chunks:

```
POST / HTTP/1.1
Content-Length: 4
Transfer-Encoding: chunked

1
Z
Q

```

A front-end using Content-Length forwards `1\r\nZ`, and the back-end waits for the rest of the chunk. A front-end that reads chunks rejects the invalid size `Q`, so the probe leaves nothing behind on a TE.CL target.

A slow response is confirmed with three rounds of control, then probe. The control keeps every header, including an obfuscated `Transfer-Encoding`, and changes only the length and body so that both framings agree. Every control must be fast and every probe slow. A probe that gets no answer at all within `--timeout` counts as slow, and such a finding has medium confidence. If the control stalls too, the target reacts to the header itself and the finding is rejected; after two of those the check stops with `early_termination:header_reactive_stall`. Later checks do not send the same `Transfer-Encoding` line again (`skipped_payloads:header_reactive=N`) and stop after one more such stall. Their payloads without the header still run.

Some routes are slow for every request body, such as a login form. When an ordinary request with a body is as slow as the control, smugglex raises its threshold to that duration and goes on, so a probe has to be slower than a normal body on that route.

If no probe is slow, smugglex leaves the start of a request line on the connection (`0\r\n\r\nGET / H`) and checks whether the following requests change. A vulnerable back-end reads the next request as `GET / HGET /path HTTP/1.1` and refuses it, whatever the application does. A default scan does this with the plain `Transfer-Encoding: chunked` only. With `--thorough` it is repeated for about 20 obfuscated spellings, which finds chains that fall for one of those and answer before they read the body. A spelling costs four requests, or one if the target refuses it. The same sequence with a harmless request must not change them. If it does, the target started blocking or rate limiting the scan, which is reported as `target_state_changed`.

Some front-ends, for example HAProxy 2.0 with several threads, keep separate back-end connections per thread or worker. The following requests then meet the planted bytes only by chance, so a vulnerable target can end in `second_request_unconfirmed` (the change did not repeat) or `target_state_changed` instead of a finding. Scan such a target again.

`cl-te` always runs first. When it finds a vulnerability, later checks leave out two kinds of probes: those that would leave bytes on the back-end connection, and those that would only prove CL.TE again. `te-cl` and `te-te` have nothing left then and are reported as `skipped:cl_te_confirmed`; other checks list the number of withheld payloads as `skipped_payloads:cl_te_confirmed=N`. With `--thorough` the second kind is sent, to list every technique that works.

## Run

```bash
smugglex -c cl-te https://target.com
```
