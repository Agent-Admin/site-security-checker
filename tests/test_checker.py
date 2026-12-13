"""Mocked checks. These tests do not open network connections."""

import json

import site_security_checker as checker


class FakeTransport:
    def __init__(self, responses, tls):
        self.responses = responses
        self.tls = tls

    def fetch(self, url, timeout):
        assert timeout == 5
        return self.responses[url]

    def tls_days_remaining(self, host, port, timeout):
        assert host == "example.com"
        assert port == 443
        assert timeout == 5
        return self.tls


def _page(**kwargs):
    base = {
        "final_url": "https://example.com/",
        "status": 200,
        "headers": {},
        "set_cookies": [],
        "body": "",
        "error": None,
    }
    base.update(kwargs)
    return checker.FetchResult(**base)


GOOD_HEADERS = {
    "strict-transport-security": ["max-age=31536000"],
    "content-security-policy": ["default-src 'self'; frame-ancestors 'none'"],
    "x-content-type-options": ["nosniff"],
    "referrer-policy": ["no-referrer"],
    "permissions-policy": ["geolocation=()"],
}


def test_healthy_site_passes():
    https = "https://example.com/"
    transport = FakeTransport(
        {
            https: _page(headers=GOOD_HEADERS, set_cookies=["id=1; Secure; HttpOnly; SameSite=Lax"]),
            "http://example.com/": _page(final_url="https://example.com/"),
            "https://example.com/.well-known/security.txt": _page(
                final_url="https://example.com/.well-known/security.txt",
                body="Contact: https://example.com/security\n",
            ),
        },
        checker.TlsInfo(90),
    )
    report = checker.run_checks("example.com", timeout=5, transport=transport)
    assert report.ok
    assert report.url == "https://example.com/"
    assert {item.status for item in report.checks} == {"PASS"}


def test_problems_are_reported():
    https = "https://example.com/"
    transport = FakeTransport(
        {
            https: _page(
                headers={"server": ["nginx/1.25.3"], "x-powered-by": ["PHP/8.2"]},
                set_cookies=["id=1; HttpOnly"],
            ),
            "http://example.com/": _page(final_url="http://example.com/", status=200),
            "https://example.com/.well-known/security.txt": _page(status=404, body="missing"),
        },
        checker.TlsInfo(5),
    )
    report = checker.run_checks("https://example.com", timeout=5, transport=transport)
    by_name = {item.name: item for item in report.checks}
    assert by_name["https"].status == "FAIL"
    assert by_name["tls"].status == "WARN"
    assert by_name["hsts"].status == "FAIL"
    assert by_name["csp"].status == "WARN"
    assert by_name["content-type-options"].status == "FAIL"
    assert by_name["cookies"].status == "FAIL"
    assert by_name["server-header"].status == "FAIL"
    assert "nginx/1.25.3" in by_name["server-header"].detail
    assert by_name["security-txt"].status == "WARN"
    assert report.ok is False


def test_cli_json_exit_code_and_warnings(monkeypatch, capsys):
    report = checker.Report(
        "https://example.com/",
        [checker.Finding("csp", "WARN", "Content-Security-Policy is missing")],
    )
    monkeypatch.setattr(checker, "run_checks", lambda *args, **kwargs: report)

    assert checker.main(["https://example.com", "--json", "--timeout", "5"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert payload["summary"] == {"pass": 0, "warn": 1, "fail": 0}
    assert payload["checks"][0]["name"] == "csp"

    failed = checker.Report(
        "https://example.com/",
        [checker.Finding("hsts", "FAIL", "missing")],
    )
    monkeypatch.setattr(checker, "run_checks", lambda *args, **kwargs: failed)
    assert checker.main(["https://example.com"]) == 1
    assert "FAIL" in capsys.readouterr().out
    assert checker.main(["", "--timeout", "0"]) == 2


def test_cert_date_parsing():
    parsed = checker._parse_not_after("Jun  1 00:00:00 2026 GMT")
    assert parsed.year == 2026
    assert parsed.month == 6
    assert parsed.tzinfo is not None
    secure, httponly, samesite = checker._cookie_flags("a=b; Secure; SameSite=None")
    assert secure is True
    assert httponly is False
    assert samesite == "None"
