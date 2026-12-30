"""Tests for PhishShield. Run: python3 -m pytest tests/ -q
(or directly: python3 tests/test_phishshield.py)"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from phishshield import analyze, levenshtein, registrable_domain  # noqa: E402


def names(report):
    return {s.name for s in report.signals}


def test_legit_paypal_is_low():
    r = analyze("https://www.paypal.com/login")
    assert r.verdict == "low" and r.score < 20


def test_legit_apple_is_low():
    r = analyze("https://www.apple.com/shop")
    assert r.verdict == "low"


def test_brand_in_subdomain_is_high_or_critical():
    r = analyze("https://paypal.secure-login-verify.example.com/account/update")
    assert r.score >= 45 and "brand_impersonation" in names(r)


def test_ip_host_login_is_high():
    r = analyze("http://203.0.113.7/login/verify-account")
    assert r.score >= 45 and "ip_host" in names(r)


def test_at_symbol_trick():
    r = analyze("https://www.paypal.com@evil.example.net/login")
    assert "at_symbol" in names(r) and r.score >= 45


def test_typosquat_digit_swap():
    r = analyze("https://paypa1.example.com/login")
    assert "typosquat_lookalike" in names(r)


def test_typosquat_near_miss():
    r = analyze("https://microsft.example.com/login")
    assert "typosquat_lookalike" in names(r)


def test_shortener_flagged():
    r = analyze("https://bit.ly/3xYzAbc")
    assert "url_shortener" in names(r)


def test_suspicious_tld_and_keywords():
    r = analyze("http://example-bank-login.xyz/verify")
    assert "suspicious_tld" in names(r)
    assert "credential_keywords" in names(r)
    assert "plain_http" in names(r)


def test_punycode_flagged():
    r = analyze("https://xn--pypal-4ve.example.com/login")
    assert "punycode" in names(r)


def test_nonstandard_port():
    r = analyze("https://example.com:8443/login")
    assert "nonstandard_port" in names(r)


def test_many_subdomains():
    r = analyze("https://a.b.c.d.example.com/login")
    assert "many_subdomains" in names(r)


def test_score_capped_at_100():
    r = analyze("http://paypal.verify.secure-login-update.example.xyz:8080/"
                "account/password/confirm?x=%41%42%43%44%45")
    assert 0 <= r.score <= 100 and r.verdict in ("high", "critical")


def test_levenshtein_basics():
    assert levenshtein("paypal", "paypal") == 0
    assert levenshtein("paypal", "paypa1") == 1
    assert levenshtein("microsoft", "microsft") == 1
    assert levenshtein("", "abc") == 3


def test_registrable_domain():
    assert registrable_domain("www.paypal.com") == "paypal.com"
    assert registrable_domain("a.b.example.co.uk") == "example.co.uk"
    assert registrable_domain("example.com") == "example.com"


def test_missing_scheme_still_analyzed():
    r = analyze("paypal-secure-login.example.xyz/verify")
    assert r.score >= 45


if __name__ == "__main__":
    fns = [(n, f) for n, f in sorted(globals().items())
           if n.startswith("test_") and callable(f)]
    failed = 0
    for name, fn in fns:
        try:
            fn()
            print(f"PASS {name}")
        except AssertionError as e:
            failed += 1
            print(f"FAIL {name}: {e}")
    print(f"\n{len(fns) - failed}/{len(fns)} tests passed")
    sys.exit(1 if failed else 0)
