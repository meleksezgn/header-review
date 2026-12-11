# HTTP Header Review

A small Python CLI that reviews security headers from saved HTTP responses and produces remediation notes in text, JSON, or Markdown. The tool runs offline and makes no network requests.

## Quick start

Requires Python 3.9 or newer. The examples use synthetic application responses and the CLI has no external dependencies.

```sh
python3 header_review.py examples/html-response.txt --scheme https
python3 header_review.py examples/api-response.txt --scheme https --format json
```

The HTML example reports a positive HSTS duration, asks for `nosniff`, and flags the framing policy for review because its CSP runs in report-only mode. The JSON API example skips the HTML framing check.

## Batch and retest reports

Pass several captures to review them in one report:

```sh
python3 header_review.py examples/html-response.txt examples/api-response.txt --scheme https --format markdown > review.md
```

For a remediation retest, use two captures of the same endpoint and response type, ordered before then after:

```sh
python3 header_review.py examples/html-response.txt examples/html-response-fixed.txt --scheme https --compare --format markdown > retest.md
```

The retest compares the status of each check. The synthetic example shows both MIME sniffing and framing policy moving from `REVIEW` to `PASS`. Use captures with the same scheme, endpoint, and comparable request context so the changes are meaningful.

## What it checks

| Check | Behavior |
| --- | --- |
| HSTS | Looks for a positive `max-age` in the first HSTS header on an HTTPS response. |
| MIME sniffing | Checks for a single `X-Content-Type-Options: nosniff` header. |
| Framing policy | For HTML, checks enforced CSP `frame-ancestors` and falls back to `X-Frame-Options` where applicable. Custom allowlists need review. |

A review status calls for manual assessment. A pass means the saved response met the specific check shown. Each input is assessed independently, so the results are limited to the responses in the supplied files.

## Input and output

Supply an HTTP status line followed by response headers. Blank-line-separated response blocks are accepted, with checks applied to the last block in each capture. Use a header-only capture. Specify the transport shared by the captures with `--scheme https` or `--scheme http`. The default `unknown` skips HSTS. Reports describe the checks without echoing captured header values.

Single-file JSON contains `http_status`, `scheme`, and `checks`. Batch JSON contains a `captures` array, with a `capture` filename for each result, and a `comparison` array when requested.

The command returns exit code 0 when a report is produced, regardless of its findings, and 2 for invalid input or unreadable captures. If an input fails, the command reports the error to stderr and emits no partial report.
