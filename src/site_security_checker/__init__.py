"""Read-only website security checks.

The CLI sends a few GET requests and one TLS handshake. It does not guess
hidden paths, brute-force anything, or try exploits.
"""

from __future__ import annotations

import argparse
import json
import re
import socket
import ssl
import sys
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Protocol
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

USER_AGENT = "site-security-checker/0.1.0 (read-only security check)"
WARN_WITHIN_DAYS = 30
_BODY_LIMIT = 65536

__all__ = ["Finding", "Report", "main", "run_checks"]


@dataclass(frozen=True)
class Finding:
    name: str
    status: str
    detail: str


@dataclass
class FetchResult:
    final_url: str
    status: int
    headers: dict[str, list[str]]
    set_cookies: list[str]
    body: str = ""
    error: str | None = None


@dataclass(frozen=True)
class TlsInfo:
    days: int | None
    error: str | None = None


class Transport(Protocol):
    def fetch(self, url: str, timeout: float) -> FetchResult: ...

    def tls_days_remaining(self, host: str, port: int, timeout: float) -> TlsInfo: ...


@dataclass
class Report:
    url: str
    checks: list[Finding]

    @property
    def ok(self) -> bool:
        return all(check.status != "FAIL" for check in self.checks)

    def summary(self) -> dict[str, int]:
        return {
            "pass": sum(check.status == "PASS" for check in self.checks),
            "warn": sum(check.status == "WARN" for check in self.checks),
            "fail": sum(check.status == "FAIL" for check in self.checks),
        }

    def text(self) -> str:
        lines = [f"URL: {self.url}", ""]
        for check in self.checks:
            lines.append(f"{check.status:<4}  {check.name:<22}  {check.detail}")
        counts = self.summary()
        lines.append("")
        lines.append(
            f"{counts['pass']} passed, {counts['warn']} warnings, {counts['fail']} failed"
        )
        return "\n".join(lines)

    def to_dict(self) -> dict[str, object]:
        return {
            "url": self.url,
            "ok": self.ok,
            "summary": self.summary(),
            "checks": [asdict(check) for check in self.checks],
        }


def _parse_not_after(value: str) -> datetime:
    text = value.strip()
    if text.endswith(" GMT"):
        text = text[: -len(" GMT")]
    parsed = datetime.strptime(text, "%b %d %H:%M:%S %Y")
    return parsed.replace(tzinfo=timezone.utc)


def _host_display(host: str) -> str:
    return f"[{host}]" if ":" in host else host


def _origin(scheme: str, host: str, port: int | None) -> str:
    default = 443 if scheme == "https" else 80
    netloc = _host_display(host)
    if port and port != default:
        netloc = f"{netloc}:{port}"
    return f"{scheme}://{netloc}/"


def _target(url: str) -> tuple[str, str, int]:
    raw = url.strip()
    if not raw:
        raise ValueError("URL is required")
    if "://" not in raw:
        raw = "https://" + raw
    parsed = urlparse(raw)
    host = parsed.hostname
    if parsed.scheme not in {"http", "https"} or not host:
        raise ValueError(f"invalid URL: {url}")
    port = 443 if parsed.port in (None, 80) else parsed.port
    return _origin("https", host, port), host, port


def _header(headers: dict[str, list[str]], name: str) -> str | None:
    values = headers.get(name.lower())
    if not values:
        return None
    return values[0]


def _short(value: str) -> str:
    text = " ".join(value.split())
    if len(text) <= 80:
        return text
    return text[:77] + "..."


def _cookie_flags(header: str) -> tuple[bool, bool, str | None]:
    secure = False
    httponly = False
    samesite: str | None = None
    for part in header.split(";")[1:]:
        piece = part.strip()
        if not piece:
            continue
        if "=" in piece:
            key, val = piece.split("=", 1)
            if key.strip().lower() == "samesite" and val.strip():
                samesite = val.strip()
        elif piece.lower() == "secure":
            secure = True
        elif piece.lower() == "httponly":
            httponly = True
    return secure, httponly, samesite


def _from_response(resp: object) -> FetchResult:
    body = resp.read(_BODY_LIMIT).decode("utf-8", errors="replace")  # type: ignore[attr-defined]
    headers: dict[str, list[str]] = {}
    message = resp.headers  # type: ignore[attr-defined]
    for key in message.keys():
        headers[key.lower()] = list(message.get_all(key) or [])
    status = getattr(resp, "status", None)
    if status is None:
        status = resp.getcode()  # type: ignore[attr-defined]
    return FetchResult(
        final_url=resp.geturl(),  # type: ignore[attr-defined]
        status=int(status),
        headers=headers,
        set_cookies=list(message.get_all("Set-Cookie") or []),
        body=body,
    )


class UrllibTransport:
    def fetch(self, url: str, timeout: float) -> FetchResult:
        request = Request(url, headers={"User-Agent": USER_AGENT}, method="GET")
        try:
            with urlopen(request, timeout=timeout) as response:  # noqa: S310
                return _from_response(response)
        except HTTPError as exc:
            return _from_response(exc)
        except URLError as exc:
            return FetchResult(url, 0, {}, [], error=str(exc.reason))
        except OSError as exc:
            return FetchResult(url, 0, {}, [], error=str(exc))

    def tls_days_remaining(self, host: str, port: int, timeout: float) -> TlsInfo:
        context = ssl.create_default_context()
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with context.wrap_socket(sock, server_hostname=host) as secure:
                    cert = secure.getpeercert()
        except ssl.SSLCertVerificationError as exc:
            message = getattr(exc, "verify_message", None) or str(exc)
            return TlsInfo(None, f"Certificate is not valid: {message}")
        except OSError as exc:
            return TlsInfo(None, f"TLS connection failed: {exc}")
        if not cert or "notAfter" not in cert:
            return TlsInfo(None, "TLS peer did not present a certificate")
        expires = _parse_not_after(str(cert["notAfter"]))
        days = (expires - datetime.now(timezone.utc)).days
        return TlsInfo(days)


def _https_finding(https: FetchResult, http: FetchResult) -> Finding:
    if https.error:
        return Finding("https", "FAIL", f"HTTPS is unavailable: {https.error}")
    if urlparse(https.final_url).scheme != "https":
        return Finding("https", "FAIL", "Request did not stay on HTTPS")
    if http.error:
        return Finding("https", "PASS", "HTTPS is available and HTTP is not served")
    if urlparse(http.final_url).scheme == "https":
        return Finding("https", "PASS", "HTTP redirects to HTTPS")
    return Finding("https", "FAIL", "HTTP does not redirect to HTTPS")


def _tls_finding(info: TlsInfo) -> Finding:
    if info.error or info.days is None:
        return Finding("tls", "FAIL", info.error or "Certificate expiry could not be read")
    if info.days < 0:
        return Finding("tls", "FAIL", f"Certificate expired {abs(info.days)} days ago")
    if info.days < WARN_WITHIN_DAYS:
        return Finding("tls", "WARN", f"Certificate expires in {info.days} days")
    return Finding("tls", "PASS", f"Certificate valid for {info.days} days")


def _header_findings(headers: dict[str, list[str]]) -> list[Finding]:
    findings: list[Finding] = []
    hsts = _header(headers, "strict-transport-security")
    if hsts and re.search(r"max-age=\s*[1-9]\d*", hsts, re.IGNORECASE):
        findings.append(Finding("hsts", "PASS", "Strict-Transport-Security is set"))
    else:
        findings.append(
            Finding("hsts", "FAIL", "Strict-Transport-Security is missing or max-age is 0")
        )

    csp = _header(headers, "content-security-policy")
    if csp:
        findings.append(Finding("csp", "PASS", "Content-Security-Policy is set"))
    else:
        findings.append(Finding("csp", "WARN", "Content-Security-Policy is missing"))

    nosniff = _header(headers, "x-content-type-options")
    if nosniff and nosniff.strip().lower() == "nosniff":
        findings.append(
            Finding("content-type-options", "PASS", "X-Content-Type-Options is nosniff")
        )
    else:
        findings.append(
            Finding("content-type-options", "FAIL", "X-Content-Type-Options is not nosniff")
        )

    framing = _header(headers, "x-frame-options")
    framed = bool(framing and framing.strip().upper() in {"DENY", "SAMEORIGIN"})
    if csp and re.search(r"frame-ancestors\s+", csp, re.IGNORECASE):
        framed = True
    if framed:
        findings.append(Finding("framing", "PASS", "Clickjacking protection is set"))
    else:
        findings.append(
            Finding("framing", "WARN", "No X-Frame-Options or CSP frame-ancestors")
        )

    referrer = _header(headers, "referrer-policy")
    if referrer and referrer.strip().lower() != "unsafe-url":
        findings.append(Finding("referrer-policy", "PASS", "Referrer-Policy is set"))
    elif referrer:
        findings.append(Finding("referrer-policy", "WARN", "Referrer-Policy is unsafe-url"))
    else:
        findings.append(Finding("referrer-policy", "WARN", "Referrer-Policy is missing"))

    if _header(headers, "permissions-policy"):
        findings.append(Finding("permissions-policy", "PASS", "Permissions-Policy is set"))
    else:
        findings.append(Finding("permissions-policy", "WARN", "Permissions-Policy is missing"))
    return findings


def _cookie_finding(set_cookies: list[str]) -> Finding:
    if not set_cookies:
        return Finding("cookies", "PASS", "No cookies set")
    missing_secure = 0
    missing_httponly = 0
    missing_samesite = 0
    for header in set_cookies:
        secure, httponly, samesite = _cookie_flags(header)
        missing_secure += not secure
        missing_httponly += not httponly
        missing_samesite += not samesite
    problems: list[str] = []
    if missing_secure:
        problems.append(f"{missing_secure} without Secure")
    if missing_httponly:
        problems.append(f"{missing_httponly} without HttpOnly")
    if missing_samesite:
        problems.append(f"{missing_samesite} without SameSite")
    if not problems:
        return Finding(
            "cookies",
            "PASS",
            f"All {len(set_cookies)} cookie(s) set Secure, HttpOnly, and SameSite",
        )
    status = "FAIL" if missing_secure else "WARN"
    return Finding("cookies", status, "Cookies: " + ", ".join(problems))


def _server_finding(headers: dict[str, list[str]]) -> Finding:
    server = _header(headers, "server")
    powered = _header(headers, "x-powered-by")
    disclosed: list[str] = []
    if server and re.search(r"\d", server):
        disclosed.append(f"Server version ({_short(server)})")
    if powered:
        disclosed.append(f"X-Powered-By ({_short(powered)})")
    if disclosed:
        return Finding("server-header", "FAIL", "Response discloses " + " and ".join(disclosed))
    if server:
        return Finding(
            "server-header",
            "WARN",
            f"Server header names the software ({_short(server)}) without a version",
        )
    return Finding("server-header", "PASS", "No Server or X-Powered-By disclosure")


def _security_txt_finding(result: FetchResult) -> Finding:
    if result.error:
        return Finding("security-txt", "WARN", f"Could not fetch security.txt: {result.error}")
    if result.status == 200 and re.search(r"(?im)^\s*contact\s*:", result.body):
        return Finding("security-txt", "PASS", "security.txt is present")
    if result.status == 200:
        return Finding(
            "security-txt",
            "WARN",
            "security.txt URL responded but has no Contact field",
        )
    return Finding("security-txt", "WARN", "security.txt is not published")


def _skipped(name: str) -> Finding:
    return Finding(name, "WARN", "Skipped because HTTPS is unavailable")


def run_checks(
    url: str,
    timeout: float = 10.0,
    transport: Transport | None = None,
) -> Report:
    """Run every check. Pass a transport in tests so nothing touches the network."""
    display, host, port = _target(url)
    client = transport or UrllibTransport()
    https_url = display
    http_port = port if port != 443 else None
    http_url = _origin("http", host, http_port)
    https = client.fetch(https_url, timeout)
    http = client.fetch(http_url, timeout)
    checks = [_https_finding(https, http), _tls_finding(client.tls_days_remaining(host, port, timeout))]
    if https.error:
        checks.extend(
            _skipped(name)
            for name in (
                "hsts",
                "csp",
                "content-type-options",
                "framing",
                "referrer-policy",
                "permissions-policy",
                "cookies",
                "server-header",
                "security-txt",
            )
        )
        return Report(display, checks)

    checks.extend(_header_findings(https.headers))
    checks.append(_cookie_finding(https.set_cookies))
    checks.append(_server_finding(https.headers))
    security_url = https_url.rstrip("/") + "/.well-known/security.txt"
    checks.append(_security_txt_finding(client.fetch(security_url, timeout)))
    return Report(display, checks)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="site-security-checker",
        description="Run read-only security checks against a website you are allowed to test.",
    )
    parser.add_argument("url", help="Website URL or hostname")
    parser.add_argument("--json", action="store_true", help="Print machine-readable JSON")
    parser.add_argument(
        "--timeout",
        type=float,
        default=10.0,
        help="Per-request timeout in seconds (default: 10)",
    )
    args = parser.parse_args(argv)
    if args.timeout <= 0:
        print("error: timeout must be positive", file=sys.stderr)
        return 2
    try:
        report = run_checks(args.url, timeout=args.timeout)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        json.dump(report.to_dict(), sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        print(report.text())
    return 0 if report.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
