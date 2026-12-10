+++
title = "CL-Edge"
description = "Edge cases in Content-Length parsing"
+++

This check looks for inconsistent parsing of malformed or ambiguous `Content-Length` headers.

## Edge Cases

- Duplicate Content-Length headers with different values
- Content-Length with leading zeros, spaces, or signs
- Negative or extremely large values

## Run

```bash
smugglex -c cl-edge https://target.com
```
