#!/usr/bin/env python3
"""
PhishShield — Phishing URL Risk Analyzer.

A pure-Python, dependency-free, heuristic tool that scores a URL from
0 (looks ordinary) to 100 (stacked with phishing signals) and explains
every signal that fired, in plain words.

DISCLAIMER: PhishShield is an educational heuristic tool. A low score
does NOT prove a link is safe, and a high score does NOT prove it is
malicious. Attackers constantly change tactics. Always verify through
the official app/website you navigate to yourself, and never enter
credentials from a link someone sent you.

Usage:
    python3 phishshield.py https://example.com/login
    python3 phishshield.py --json https://example.com/login
    python3 phishshield.py --file sample_urls.txt
    python3 phishshield.py --file sample_urls.txt --json

Exit codes: 0 = low, 1 = medium, 2 = high, 3 = critical
(batch mode: exit code reflects the highest-risk URL in the file).
"""

import argparse
import ipaddress
import json
import re
import sys
from dataclasses import asdict, dataclass, field
from urllib.parse import unquote, urlparse

# ---------------------------------------------------------------- brands
# brand token -> official registrable domains (the real home of the brand)
BRANDS = {
    "paypal": {"paypal.com"},
    "apple": {"apple.com", "icloud.com"},
    "microsoft": {"microsoft.com", "live.com", "outlook.com", "office.com"},
    "amazon": {"amazon.com", "amazon.co.uk", "amazon.de", "amazon.ca"},
    "google": {"google.com", "gmail.com", "youtube.com"},
    "facebook": {"facebook.com", "meta.com"},
    "instagram": {"instagram.com"},
    "netflix": {"netflix.com"},
    "chase": {"chase.com", "jpmorganchase.com"},
    "bankofamerica": {"bankofamerica.com"},
    "wellsfargo": {"wellsfargo.com"},
    "coinbase": {"coinbase.com"},
    "binance": {"binance.com"},
    "github": {"github.com"},
    "linkedin": {"linkedin.com"},
    "irs": {"irs.gov"},
    "usps": {"usps.com"},
    "fedex": {"fedex.com"},
    "dhl": {"dhl.com"},
}

SUSPICIOUS_TLDS = {
    "zip", "mov", "xyz", "top", "click", "link", "gq", "tk", "ml", "cf",
    "ga", "work", "support", "online", "site", "fun", "icu", "buzz",
    "rest", "cam", "monster", "quest", "sbs", "cfd",
}

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy", "tiny.cc", "s.id",
}

CREDENTIAL_KEYWORDS = {
    "login", "signin", "sign-in", "verify", "verification", "secure",
    "update", "password", "passwd", "account", "confirm", "suspended",
    "unlock", "recover", "billing", "wallet", "auth", "credential",
}

# two-label public suffixes we care about (keeps registrable-domain simple)
MULTI_SUFFIXES = {"co.uk", "org.uk", "com.au", "co.jp", "com.br", "co.in"}


@dataclass
class Signal:
    name: str
    points: int
    detail: str


@dataclass
class Report:
    url: str
    score: int
    verdict: str  # low | medium | high | critical
    host: str
    signals: list = field(default_factory=list)

    def to_dict(self):
        return asdict(self)


def levenshtein(a: str, b: str) -> int:
    """Classic edit distance (insert/delete/substitute), O(len(a)*len(b))."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1,          # deletion
                           cur[j - 1] + 1,       # insertion
                           prev[j - 1] + (ca != cb)))  # substitution
        prev = cur
    return prev[-1]


def registrable_domain(host: str) -> str:
    """Best-effort registrable domain: last 2 labels (3 for co.uk style)."""
    labels = [p for p in host.split(".") if p]
    if len(labels) <= 2:
        return host
    if ".".join(labels[-2:]) in MULTI_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _verdict(score: int) -> str:
    if score >= 70:
        return "critical"
    if score >= 45:
        return "high"
    if score >= 20:
        return "medium"
    return "low"


def analyze(raw_url: str) -> Report:
    url = raw_url.strip()
    signals = []

    def add(name, points, detail):
        signals.append(Signal(name, points, detail))

    # ---- parse (add a scheme for parsing only if missing) -------------
    parse_target = url if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url) else "http://" + url
    parsed = urlparse(parse_target)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower().rstrip(".")
    path = unquote(parsed.path or "")
    query = unquote(parsed.query or "")
    full_lower = url.lower()

    if not host:
        add("unparseable_url", 30, "The URL has no readable host name — treat it with suspicion.")
        score = min(100, sum(s.points for s in signals))
        return Report(url, score, _verdict(score), host, signals)

    reg = registrable_domain(host)
    labels = [p for p in host.split(".") if p]
    subdomains = labels[: len(labels) - len(reg.split("."))] if len(labels) > len(reg.split(".")) else []
    sld = reg.split(".")[0] if reg else ""
    tld = labels[-1] if labels else ""

    # ---- scheme --------------------------------------------------------
    if scheme == "http":
        add("plain_http", 10, "Uses http:// instead of https:// — traffic is not encrypted, unusual for a login page.")
    elif scheme not in ("https",):
        add("odd_scheme", 15, f"Uses an unusual scheme ({scheme}://) instead of https://.")

    # ---- IP-address host ------------------------------------------------
    if _is_ip(host):
        add("ip_host", 30, f"The host is a raw IP address ({host}) instead of a domain name — legitimate brands almost never do this for logins.")

    # ---- @ trick ---------------------------------------------------------
    # Everything before @ in the authority is userinfo; browsers go to what
    # comes AFTER it. "https://paypal.com@evil.example" goes to evil.
    authority = parse_target.split("://", 1)[-1].split("/", 1)[0]
    if "@" in authority:
        add("at_symbol", 30, "Contains '@' before the host — everything before it is decoration; the browser actually goes to the part after it.")
        userinfo = authority.rsplit("@", 1)[0].lower()
        for brand, officials in BRANDS.items():
            if brand in userinfo.replace("-", "").replace(".", "") and reg not in officials:
                add("brand_impersonation", 25,
                    f"'{brand}' is placed before the '@' to look like the destination, "
                    f"but the browser actually goes to {reg}.")
                break

    # ---- punycode / homograph-ish ---------------------------------------
    if "xn--" in host:
        add("punycode", 25, "Host uses punycode (xn--) — international characters that can imitate Latin letters, a classic homograph trick.")
    if re.search(r"[^\x00-\x7f]", host):
        add("non_ascii_host", 20, "Host contains non-ASCII characters that may look like ordinary letters.")

    # ---- brand impersonation --------------------------------------------
    haystack_parts = {
        "subdomain": ".".join(subdomains),
        "domain": sld,
        "path": path.lower(),
    }
    for brand, officials in BRANDS.items():
        if reg in officials:
            continue  # the real brand home — no impersonation
        for where, text in haystack_parts.items():
            if brand in text.replace("-", "").replace("_", ""):
                pts = 35 if where in ("subdomain", "domain") else 20
                add("brand_impersonation", pts,
                    f"'{brand}' appears in the {where}, but the real domain is {reg}, "
                    f"not {' or '.join(sorted(officials))} — a brand name where it does not belong.")
                break

    # ---- typosquat lookalike (Levenshtein vs brand names) ----------------
    if not _is_ip(host):
        for label in labels[:-1]:  # every label except the TLD
            clean = label.replace("-", "")
            hit = None
            for brand, officials in BRANDS.items():
                if reg in officials or clean == brand:
                    continue
                dist = levenshtein(clean, brand)
                swapped = clean.translate(str.maketrans("0134578", "oieastb"))
                if (1 <= dist <= 2 and len(brand) >= 5) or (swapped == brand and clean != brand):
                    hit = (brand, dist)
                    break
            if hit:
                add("typosquat_lookalike", 30,
                    f"'{label}' is a near-miss spelling of '{hit[0]}' (edit distance {hit[1]}) — typosquatting.")
                break

    # ---- suspicious TLD ---------------------------------------------------
    if tld in SUSPICIOUS_TLDS and not _is_ip(host):
        add("suspicious_tld", 15, f"Ends in .{tld}, a cheap/free TLD heavily abused for throwaway phishing sites.")

    # ---- URL shortener ------------------------------------------------------
    if reg in SHORTENERS or host in SHORTENERS:
        add("url_shortener", 15, f"{reg} is a link shortener — the real destination is hidden until you click.")

    # ---- excessive subdomains ----------------------------------------------
    if _is_ip(host):
        pass
    elif len(subdomains) >= 3:
        add("many_subdomains", 15, f"{len(subdomains)} subdomains stacked up ({'.'.join(subdomains)}…) — often used to bury the real domain.")
    elif len(subdomains) == 2:
        add("many_subdomains", 8, "Two subdomains — more than most legitimate login pages use.")

    # ---- hyphens / digits in domain -----------------------------------------
    host_labels = [] if _is_ip(host) else labels[:-1]
    hyphens = max((lbl.count("-") for lbl in host_labels), default=0)
    if hyphens >= 2:
        add("hyphen_domain", 12, f"The domain name has {hyphens} hyphens — real brands rarely hyphenate their own name like this.")
    elif hyphens == 1:
        add("hyphen_domain", 6, "The domain name contains a hyphen, uncommon for a major brand's real site.")
    digits = max((sum(ch.isdigit() for ch in lbl) for lbl in host_labels), default=0)
    if digits >= 3:
        add("digits_in_domain", 10, f"The domain name contains {digits} digits — a throwaway-domain pattern.")
    if any(re.search(r"[a-z][0-9]|[0-9][a-z]", lbl) for lbl in host_labels):
        add("letter_digit_mix", 8, "Letters and digits are mixed inside the domain name (e.g. paypa1), a lookalike trick.")

    # ---- credential keywords --------------------------------------------------
    text_for_keywords = (host + path + "?" + query).lower()
    found = sorted(k for k in CREDENTIAL_KEYWORDS if k in text_for_keywords)
    if found:
        add("credential_keywords", min(20, 6 * len(found)),
            "Credential-pressure words in the URL: " + ", ".join(found) +
            " — phishing pages lean on login/verify/secure language.")

    # ---- length / encoding ------------------------------------------------------
    if len(url) > 120:
        add("very_long_url", 12, f"The URL is {len(url)} characters long — length is used to hide the real destination.")
    elif len(url) > 75:
        add("long_url", 6, f"The URL is {len(url)} characters long, longer than a typical login link.")
    encoded = len(re.findall(r"%[0-9a-fA-F]{2}", url))
    if encoded >= 4:
        add("encoded_chars", 12, f"{encoded} percent-encoded characters — encoding is used to disguise readable text.")
    elif encoded >= 1 and "%2" in full_lower:
        add("encoded_chars", 6, "Percent-encoded characters hide part of the real address.")

    # ---- port ---------------------------------------------------------------------
    try:
        port = parsed.port
    except ValueError:
        port = None
        add("bad_port", 15, "The port part of the URL is malformed.")
    if port and port not in (80, 443):
        add("nonstandard_port", 15, f"Uses non-standard port {port} — legitimate login pages almost always use the default port.")

    # ---- double slash / redirect-ish path ------------------------------------------
    if "//" in path:
        add("double_slash_path", 8, "A '//' inside the path can be used to fake a redirect to another site.")

    # ---- trusted-brand discount -------------------------------------------------------
    # If the registrable domain IS an official brand domain and nothing
    # structural fired, keep the score at/near zero even if keywords matched
    # (e.g. paypal.com/login legitimately contains "login").
    official = any(reg in officials for officials in BRANDS.values())
    structural = {"ip_host", "at_symbol", "punycode", "brand_impersonation",
                  "typosquat_lookalike", "url_shortener", "nonstandard_port"}
    if official and not (structural & {s.name for s in signals}):
        signals = [s for s in signals if s.name not in ("credential_keywords", "hyphen_domain")]
        if scheme == "https" and not signals:
            add("official_domain", 0, f"{reg} is the official domain for this brand and the link uses https.")

    score = max(0, min(100, sum(s.points for s in signals)))
    return Report(url, score, _verdict(score), host, signals)


VERDICT_EXIT = {"low": 0, "medium": 1, "high": 2, "critical": 3}
VERDICT_ICON = {"low": "🟢", "medium": "🟡", "high": "🟠", "critical": "🔴"}


def format_report(r: Report) -> str:
    lines = [
        f"{VERDICT_ICON[r.verdict]} {r.url}",
        f"   Risk score: {r.score}/100 — {r.verdict.upper()}",
    ]
    if r.signals:
        for s in sorted(r.signals, key=lambda s: -s.points):
            lines.append(f"   [{s.points:>3}] {s.name}: {s.detail}")
    else:
        lines.append("   No phishing signals detected (not a guarantee of safety).")
    return "\n".join(lines)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description="PhishShield — heuristic phishing URL risk analyzer (educational).")
    ap.add_argument("url", nargs="?", help="a single URL to analyze")
    ap.add_argument("--file", help="text file with one URL per line (# = comment)")
    ap.add_argument("--json", action="store_true", help="machine-readable JSON output")
    args = ap.parse_args(argv)

    urls = []
    if args.file:
        with open(args.file, encoding="utf-8") as fh:
            urls = [ln.strip() for ln in fh if ln.strip() and not ln.strip().startswith("#")]
    elif args.url:
        urls = [args.url]
    else:
        ap.print_usage(sys.stderr)
        print("error: give a URL or --file", file=sys.stderr)
        return 64

    reports = [analyze(u) for u in urls]
    if args.json:
        print(json.dumps([r.to_dict() for r in reports], indent=2))
    else:
        print("🛡️  PhishShield — phishing URL risk analyzer (heuristic, educational)\n")
        for r in reports:
            print(format_report(r))
            print()
        print("Reminder: a low score is not proof of safety. Navigate to the "
              "official site/app yourself instead of trusting a sent link.")
    return max(VERDICT_EXIT[r.verdict] for r in reports)


if __name__ == "__main__":
    sys.exit(main())
