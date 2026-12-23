+++
title = "CL-Edge"
description = "Edge cases in Content-Length parsing"
+++

This check looks for inconsistent parsing of malformed or ambiguous `Content-Length` headers.

## Edge Cases

- Duplicate Content-Length headers with different values
- Content-Length with leading zeros or spaces
- Signed, hexadecimal, decimal, and scientific notation
- Unusual chunk sizes, chunk extensions, and trailers

Many of these payloads also carry a `Transfer-Encoding` header. They are left out when an earlier check has already confirmed what they test, or has shown that the target stalls on that header line. `diagnostics` then lists their number, for example `skipped_payloads:cl_te_confirmed=25`; the `Content-Length` payloads always run.

No payload declares more bytes than it sends. Any server that uses Content-Length would wait for the missing bytes, vulnerable or not.

## Run

```bash
smugglex -c cl-edge https://target.com
```
