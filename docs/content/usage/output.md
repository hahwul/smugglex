+++
title = "Output"
description = "Plain text and JSON report formats in smugglex"
+++

## Plain Text

smugglex defaults to plain text. Timestamped log lines (`INF`, `WRN`, and `ERR`) show progress, and smugglex prints the details of each finding separately.

```bash
smugglex https://target.com
```

```
09:15AM WRN smuggling found 1 vulnerability(ies)

=== CL.TE Vulnerability Details ===
Status: VULNERABLE (Confidence: High)
Payload Index: 3
Attack Response: 200
Timing: Normal: 45ms, Attack: 5023ms
Signals: timing-anomaly
HTTP Raw Request:
────────────────────────────────────────────────────────────
POST / HTTP/1.1
...
────────────────────────────────────────────────────────────
```

When nothing is found, smugglex logs `smuggling found 0 vulnerabilities`.

## JSON (Machine Readable)

Use `-f json` or `--json` for a JSON report.

```bash
smugglex --json https://target.com
# or the equivalent:
smugglex -f json https://target.com
```

In JSON mode, stdout contains only the JSON report. Every report has a `results` array and a `summary` object, even for a single target.

| Exit code | Meaning |
|-----------|---------|
| `0` | No vulnerabilities found |
| `1` | At least one vulnerability found |
| `2` | Usage, input, scan, or report write error when no vulnerability was found |

```json
{
  "smugglex_version": "0.4.0",
  "timestamp": "...",
  "results": [
    { "target": "...", "checks": [...] },
    { "target": "...", "checks": [], "error": "URL parse error: ..." },
    ...
  ],
  "summary": {
    "total_targets": 12,
    "vulnerable_targets": 3,
    "total_checks": 84,
    "vulnerable_checks": 5
  }
}
```

Use `-o` to save a copy of the report to a file.

```bash
smugglex --json -o report.json https://target.com
```

## Export Payloads

Save vulnerable payloads as raw HTTP requests for manual verification.

```bash
smugglex --export-payloads ./payloads https://target.com
```

Each file contains one raw HTTP request. File names follow the pattern `<proto>_<host>_<check>_<index>.txt`. One example is `payloads/https_target_com_cl-te_3.txt`.
