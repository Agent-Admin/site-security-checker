# site-security-checker

Small command-line tool that runs a few read-only checks against a website and prints a PASS / WARN / FAIL report.

It checks:

- HTTPS is available and plain HTTP redirects to it
- TLS certificate validity and days until expiry
- Security headers (HSTS, Content-Security-Policy, X-Content-Type-Options, framing protection, Referrer-Policy, Permissions-Policy)
- Cookie `Secure`, `HttpOnly`, and `SameSite` flags
- `Server` and `X-Powered-By` version leaks
- `/.well-known/security.txt`

The scan sends a handful of GET requests with a clear User-Agent. It does not guess paths, brute-force anything, or attempt exploits.

**Only scan sites you own or have permission to test.**

## Install

```bash
pip install .
```

Python 3.11 or newer. The tool uses the standard library only.

## Usage

```bash
site-security-checker https://example.com
site-security-checker example.com --timeout 5
site-security-checker https://example.com --json
```

`--timeout` is the per-request timeout in seconds (default 10). The process exits `0` when nothing failed (warnings are allowed) and `1` when any check fails. Invalid arguments exit `2`.

### Sample report

```text
URL: https://example.com/

PASS  https                  HTTP redirects to HTTPS
PASS  tls                    Certificate valid for 90 days
FAIL  hsts                   Strict-Transport-Security is missing or max-age is 0
WARN  csp                    Content-Security-Policy is missing
PASS  content-type-options  X-Content-Type-Options is nosniff
WARN  framing                No X-Frame-Options or CSP frame-ancestors
WARN  referrer-policy        Referrer-Policy is missing
WARN  permissions-policy     Permissions-Policy is missing
PASS  cookies                All 1 cookie(s) set Secure, HttpOnly, and SameSite
FAIL  server-header          Response discloses Server version (nginx/1.25.3)
WARN  security-txt           security.txt is not published

5 passed, 5 warnings, 2 failed
```

### JSON

`--json` prints one object to stdout:

```json
{
  "url": "https://example.com/",
  "ok": false,
  "summary": {"pass": 5, "warn": 5, "fail": 2},
  "checks": [
    {"name": "https", "status": "PASS", "detail": "HTTP redirects to HTTPS"}
  ]
}
```

`ok` is true when no check failed.

## Development

```bash
pip install -e ".[dev]"
pytest
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md). MIT licensed.
