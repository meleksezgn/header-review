# HTTP Header Review

A small Python CLI that reviews security headers from a saved HTTP response and produces remediation notes in text or JSON. The tool runs offline and makes no network requests.

## Quick start

Requires Python 3.9 or newer. The examples use synthetic application responses and the CLI has no external dependencies.

```sh
python3 header_review.py examples/html-response.txt --scheme https
python3 header_review.py examples/api-response.txt --scheme https --format json
```

The HTML example reports a positive HSTS duration, asks for `nosniff`, and flags the framing policy for review because its CSP runs in report-only mode. The JSON API example skips the HTML framing check.

## What it checks

| Check | Behavior |
| --- | --- |
| HSTS | Looks for a positive `max-age` in the first HSTS header on an HTTPS response. |
| MIME sniffing | Checks for a single `X-Content-Type-Options: nosniff` header. |
| Framing policy | For HTML, checks enforced CSP `frame-ancestors` and falls back to `X-Frame-Options` where applicable. Custom allowlists need review. |

A review status calls for manual assessment. A pass means the saved response met the specific check shown. The tool evaluates one captured response and does not infer application-wide behavior or browser exploitability.

## Input and output

Supply an HTTP status line followed by response headers. Blank-line-separated response blocks are accepted, with checks applied to the last block. Use a header-only capture for reliable parsing. Specify the actual transport with `--scheme https` or `--scheme http`; the default `unknown` skips HSTS. Output describes the checks without echoing captured header values.

The command returns exit code 0 when a report is produced, regardless of its findings, and 2 for invalid input or unreadable captures.
