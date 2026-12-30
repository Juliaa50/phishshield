# 🛡️ PhishShield — Phishing URL Risk Analyzer

A pure-Python, dependency-free tool that scores a URL from **0–100** for
phishing signals and **explains every signal that fired** in plain words.
Built as a cybersecurity portfolio project: detection logic you can read,
test, and argue with — not a black box.

> **Disclaimer:** PhishShield is a heuristic, educational tool. A low score
> does **not** prove a link is safe, and a high score does not prove it is
> malicious. The safest habit never changes: navigate to the official
> site/app yourself instead of trusting a link someone sent you.

## How it works

```
URL ──► parse (scheme / host / path / port)
    ──► 15+ signal checks, each adding weighted points + a plain-English reason
    ──► score capped at 100 ──► verdict: low / medium / high / critical
```

The key idea: phishing links *imitate trust*. So PhishShield looks for the
imitation — a brand name where it doesn't belong, a near-miss spelling, a
raw IP address wearing a login page, pressure words ("verify", "suspended")
on a throwaway domain.

## Signals

| Signal | Points | What it catches |
|---|---|---|
| `brand_impersonation` | 20–35 | Brand (PayPal, Apple, Microsoft…) in subdomain/domain/path/userinfo, but the real registrable domain isn't the brand's official one |
| `typosquat_lookalike` | 30 | Near-miss brand spelling via Levenshtein edit distance + digit-for-letter swaps (`paypa1`, `microsft`) |
| `ip_host` | 30 | Raw IP address host instead of a domain |
| `at_symbol` | 30 | `https://paypal.com@evil.example/` — browser goes to what follows `@` |
| `punycode` / `non_ascii_host` | 20–25 | `xn--` homograph tricks |
| `suspicious_tld` | 15 | Cheap/abused TLDs (`.xyz`, `.top`, `.click`, `.zip`…) |
| `url_shortener` | 15 | Destination hidden behind bit.ly / tinyurl / t.co… |
| `many_subdomains` | 8–15 | Stacked subdomains burying the real domain |
| `credential_keywords` | 6–20 | login / verify / secure / password / suspended… |
| `hyphen_domain`, `digits_in_domain`, `letter_digit_mix` | 6–12 | Throwaway-domain naming patterns |
| `plain_http` / `odd_scheme` | 10–15 | No encryption on a "login" page |
| `nonstandard_port` | 15 | `:8443`-style ports on a login link |
| `long_url`, `encoded_chars`, `double_slash_path` | 6–12 | Length/encoding used to hide the destination |

Official brand domains over https get an explicit all-clear instead of
keyword noise (`paypal.com/login` legitimately contains "login").

**Verdicts:** 0–19 low · 20–44 medium · 45–69 high · 70–100 critical.
**Exit codes** mirror the verdict (0/1/2/3) so scripts can gate on it.

## Run it

```bash
python3 phishshield.py https://www.paypal.com/login
python3 phishshield.py "https://paypal.secure-login-verify.example.com/account/update"
python3 phishshield.py --json https://example.com/login
python3 phishshield.py --file sample_urls.txt        # batch mode
python3 tests/test_phishshield.py                    # 16 tests, no pytest needed
python3 -m pytest tests/ -q                          # …or with pytest
```

## Example output

```
🟢 https://www.paypal.com/login
   Risk score: 0/100 — LOW
   [  0] official_domain: paypal.com is the official domain for this brand and the link uses https.

🔴 https://paypal.secure-login-verify.example.com/account/update
   Risk score: 75/100 — CRITICAL
   [ 35] brand_impersonation: 'paypal' appears in the subdomain, but the real domain
        is example.com, not paypal.com — a brand name where it does not belong.
   [ 20] credential_keywords: Credential-pressure words in the URL:
        account, login, secure, update, verify …
   [ 12] hyphen_domain: The domain name has 2 hyphens …
   [  8] many_subdomains: Two subdomains …
```

All sample URLs in `sample_urls.txt` are safe: documentation domains
(`.example`) and RFC 5737 documentation IPs. No real malicious links.

## Skills demonstrated

- **Detection engineering:** weighted, explainable rules with false-positive
  control (official-domain handling), like a mini SIEM rule set for URLs
- **Algorithms:** Levenshtein edit distance implemented from scratch
- **Python:** dataclasses, `urllib` parsing, argparse CLI, JSON output,
  meaningful exit codes, zero dependencies
- **Testing:** 16 pytest-style tests covering legit, impersonation,
  typosquat, IP-host, `@`-trick, punycode, shortener and edge cases
- **Security communication:** every alert explains *why* in plain words a
  non-expert can act on

## Roadmap

- [ ] Threat-intel feed checks (known-bad domain lists) with caching
- [ ] Domain-age / registrar lookup (newly registered = riskier)
- [ ] Redirect-chain expansion for shorteners (opt-in, sandboxed)
- [ ] ML classifier trained on labeled URL features, compared vs. rules
- [ ] Browser-extension front end reusing this scoring core

## Safety & ethics

PhishShield only *reads the text of a URL* — it never fetches the page,
never resolves the host, and sends nothing anywhere. Use it to teach and
to triage, not to accuse: heuristics flag patterns, humans make the call.
