+++
title = "TE.TE"
description = "Transfer-Encoding obfuscation attacks"
+++

Both servers support `Transfer-Encoding: chunked`, but one can be tricked into ignoring it through header obfuscation. This check sends two `Transfer-Encoding` headers, one of which only some parsers accept. The default scan uses a core set of pairs; `--thorough` sends 40+.

## Obfuscation Examples

```
Transfer-Encoding: chunked
Transfer-Encoding : chunked
Transfer-Encoding: xchunked
Transfer-Encoding: chunked\x00
Transfer-encoding: chunked
```

Additional techniques include whitespace injection, control characters, line wrapping, quote variations, header name casing, and duplicate headers.

## Detection

Either server can be the one that falls back to `Content-Length`, so each pair is tested in both directions with the [CL.TE](/checks/cl-te/) and [TE.CL](/checks/te-cl/) probes. All CL.TE probes come first, and the TE.CL probes follow only if they found nothing. The finding names the direction in its signals, for example `direction:CL.TE`.

If [CL.TE](/checks/cl-te/) already found a vulnerability, this check is skipped, because its probes would repeat the finding or corrupt other users' requests. After a TE.CL finding it tests the CL.TE direction only. Use `--thorough` to list the obfuscations that work on such a target.

## Run

```bash
smugglex -c te-te https://target.com
```

Combine with `--fuzz` for even more variations:

```bash
smugglex -c te-te --fuzz https://target.com
```
