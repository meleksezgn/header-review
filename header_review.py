"""Review security headers in a saved HTTP response."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import re
import sys


STATUS_LINE = re.compile(r"HTTP/\d+(?:\.\d+)?[ \t]+([1-5]\d{2})(?:[ \t].*)?")
HEADER_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
HTML_TYPES = {"text/html", "application/xhtml+xml"}


def parse_response(raw):
    """Read the last response in a header capture, stopping at its body."""
    lines = iter(raw.replace("\r\n", "\n").split("\n"))
    status = None
    headers = {}
    for line in lines:
        if not line.strip():
            continue
        match = STATUS_LINE.fullmatch(line)
        if not match:
            if status is None:
                raise ValueError("Expected an HTTP status line at the start of the capture.")
            break
        status = int(match.group(1))
        headers = defaultdict(list)
        for field in lines:
            if not field:
                break
            name, colon, value = field.partition(":")
            if not colon or not HEADER_NAME.fullmatch(name):
                raise ValueError("Invalid HTTP header field in the capture.")
            headers[name.lower()].append(value.strip())
    if status is None or status < 200:
        raise ValueError("Capture must contain a final HTTP response.")
    return status, headers


def review(headers, scheme):
    findings = []

    def add(check, status, observation, recommendation=None):
        findings.append({
            "check": check,
            "status": status,
            "observation": observation,
            "recommendation": recommendation,
        })

    hsts = headers.get("strict-transport-security", [])
    if scheme == "unknown":
        add("HSTS", "skipped", "Transport scheme is unknown.")
    elif scheme == "http":
        add("HSTS", "skipped", "HSTS is evaluated on HTTPS responses.")
    else:
        max_ages = []
        for directive in hsts[0].split(";") if hsts else []:
            name, _, value = directive.partition("=")
            if name.strip().lower() == "max-age":
                max_ages.append(value.strip())
        if (len(max_ages) == 1 and re.fullmatch(r"[0-9]+", max_ages[0])
                and max_ages[0].strip("0")):
            add("HSTS", "pass", "The first HSTS header has a positive max-age.")
        else:
            add("HSTS", "review", "No positive, unambiguous max-age was found in the first HSTS header.",
                "Set a valid Strict-Transport-Security max-age on HTTPS responses after confirming HTTPS readiness.")

    nosniff = headers.get("x-content-type-options", [])
    if len(nosniff) == 1 and nosniff[0].lower() == "nosniff":
        add("MIME sniffing", "pass", "A single X-Content-Type-Options header declares nosniff.")
    else:
        add("MIME sniffing", "review", "A single nosniff directive was not found.",
            "Return X-Content-Type-Options: nosniff and use the correct Content-Type.")

    content_types = headers.get("content-type", [])
    media_type = content_types[0].partition(";")[0].strip().lower() if len(content_types) == 1 else ""
    if media_type not in HTML_TYPES:
        add("Framing policy", "skipped", "The capture does not identify an HTML response.")
        return findings

    # Ignore report-only policies and use the first occurrence per enforced policy.
    framing_policies = []
    for header in headers.get("content-security-policy", []):
        for policy in header.split(","):
            for directive in policy.split(";"):
                words = directive.lower().split()
                if words and words[0] == "frame-ancestors":
                    framing_policies.append(words[1:])
                    break

    xfo = headers.get("x-frame-options", [])
    if any(policy in (["'none'"], ["'self'"]) for policy in framing_policies):
        add("Framing policy", "pass", "An enforced CSP declares frame-ancestors 'none' or 'self'.")
    elif framing_policies:
        add("Framing policy", "review", "An enforced frame-ancestors policy needs application-specific review.",
            "Check every permitted origin against the application's intended embedding behavior.")
    elif len(xfo) == 1 and xfo[0].upper() in {"DENY", "SAMEORIGIN"}:
        add("Framing policy", "pass", "X-Frame-Options declares DENY or SAMEORIGIN.")
    else:
        add("Framing policy", "review", "No recognized framing restriction was found in the capture.",
            "Define CSP frame-ancestors according to the application's intended embedding behavior.")
    return findings


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path, help="File containing a saved HTTP response header block")
    parser.add_argument("--scheme", choices=("http", "https", "unknown"), default="unknown")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    args = parser.parse_args(argv)

    try:
        status, headers = parse_response(args.capture.read_bytes().decode("latin-1"))
    except (OSError, ValueError) as error:
        print(f"Could not read capture: {error}", file=sys.stderr)
        return 2

    findings = review(headers, args.scheme)
    if args.format == "json":
        print(json.dumps({"http_status": status, "scheme": args.scheme, "checks": findings}, indent=2))
    else:
        print(f"HTTP {status} | Scheme: {args.scheme}")
        for finding in findings:
            print(f"[{finding['status'].upper()}] {finding['check']}: {finding['observation']}")
            if finding["recommendation"]:
                print(f"  {finding['recommendation']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
