+++
title = "H2C"
description = "Request smuggling through HTTP/2 cleartext upgrades"
+++

A front-end that forwards `Upgrade: h2c` to a back-end with HTTP/2 cleartext (h2c) support hands the client a raw HTTP/2 connection to that back-end. Requests sent inside it no longer pass the front-end's access rules, authentication, or logging.

## How It Works

1. smugglex sends an ordinary `GET` for the scanned path, then up to six variants of the upgrade request. It stops early after two that run into the timeout or get a `101` without a tunnel.
2. A `101 Switching Protocols` answer is not enough. smugglex speaks HTTP/2 on the same connection and sends one more `GET` for the same path. Only an HTTP/2 response to that request proves a working tunnel.
3. The result has to reproduce on a fresh connection.

No path other than the one you scan is requested. The upgrade request uses `--method`, the request inside the tunnel is always a `GET`.

## Results

| Target | Working tunnel | Result |
|--------|----------------|--------|
| `https` | Yes | Vulnerable, high confidence |
| `http` | Yes, and a different server answers inside it | Vulnerable, medium confidence |
| `http` | Yes, but the answers look the same | Not vulnerable, `h2c_upgrade_accepted` |
| Any | No | Not vulnerable, `h2c_101_without_tunnel` after a `101` |

Over TLS, HTTP/2 is negotiated with ALPN, so an accepted `Upgrade: h2c` points to a front-end that forwarded it. Over cleartext, the server may support h2c itself, which looks the same and is harmless. smugglex therefore compares the status and the headers a proxy adds or changes (`Server`, `Via`, `X-Cache`, `CF-Ray` and similar) inside and outside of the tunnel.

If a cleartext target reports `h2c_upgrade_accepted` and you know that a proxy is in front of it, check by hand whether a path the proxy blocks is reachable inside the tunnel. A load balancer that only terminates TLS and has no rules of its own can produce a finding on `https` without anything being bypassed.

## Detection Signals

| Signal | Meaning |
|--------|---------|
| `h2c_upgrade_101` | The upgrade request was answered with `101` |
| `h2c_tunnel_confirmed` | A second request was answered over HTTP/2 on the same connection |
| `h2c_tunnel_status:<code>` | Status of that answer |
| `h2c_tunnel_differs:<name>` | The status or this header differs between the tunnel and an ordinary request |

## Diagnostics

| Diagnostic | Meaning |
|------------|---------|
| `h2c_upgrade_accepted` | The tunnel works, but nothing shows that a proxy was bypassed |
| `h2c_101_without_tunnel` | `101`, but no usable HTTP/2 connection behind it |
| `h2c_tunnel_not_reproduced` | The tunnel worked once and not again |
| `h2c_probes_unanswered:<n>` | This many upgrade requests got no answer |

## Tested Variants

| Variant | Reaches the back-end when the front-end |
|---------|------------------------------------------|
| `Connection: Upgrade, HTTP2-Settings` | forwards hop-by-hop headers |
| `Connection: Upgrade` | drops the headers named in `Connection` |
| No `HTTP2-Settings` header | filters on that header |
| Lowercase `http2-settings` | filters on its usual spelling |
| `Upgrade: H2C` | compares the protocol name case-sensitively |
| `Upgrade: websocket, h2c` | allows WebSocket upgrades |

`--thorough` adds four more: two `Upgrade` lines, a space before the colon, a tab after it, and no `Connection` header.

## Run

```bash
smugglex -c h2c https://target.com
```
