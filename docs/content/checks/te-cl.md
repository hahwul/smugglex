+++
title = "TE.CL"
description = "Transfer-Encoding vs Content-Length desynchronization"
+++

The front-end uses `Transfer-Encoding: chunked`, the back-end uses `Content-Length`. The front-end sends the chunked body, but the back-end reads a fixed number of bytes.

## How It Works

```
POST / HTTP/1.1
Content-Length: 3
Transfer-Encoding: chunked

8
SMUGGLED
0

```

The front-end processes chunks. The back-end reads only 3 bytes based on Content-Length, leaving the rest as a new request.

## Detection

smugglex sends a request whose body is one byte short only for a server that uses Content-Length:

```
POST / HTTP/1.1
Content-Length: 6
Transfer-Encoding: chunked

0

X
```

A front-end that reads chunks forwards the 5 bytes `0\r\n\r\n`, and the back-end waits for the sixth. Slow responses are confirmed the same way as for [CL.TE](/checks/cl-te/).

On a CL.TE target, the `X` would stay on the back-end connection and corrupt the next request, which may belong to someone else. For that reason `te-cl` runs after `cl-te` and is skipped when `cl-te` finds a vulnerability.

When `te-cl` finds a vulnerability, later checks leave out the probes that would only prove TE.CL again and report them as `skipped_payloads:te_cl_confirmed=N`. `--thorough` sends them.

## Run

```bash
smugglex -c te-cl https://target.com
```
