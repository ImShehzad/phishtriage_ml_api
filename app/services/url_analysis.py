import ipaddress
import re
from urllib.parse import urlparse

from app.schemas.analysis import URLAnalysis, URLFinding


URL_PATTERN = re.compile(r"https?://[^\s<>\"']+|www\.[^\s<>\"']+", re.IGNORECASE)
MAX_URLS = 100
SUSPICIOUS_TLDS = (
    ".xyz", ".top", ".click", ".buzz", ".work", ".zip", ".review",
    ".country", ".tk", ".ml", ".ga", ".cf",
)
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
    "is.gd", "buff.ly", "rebrand.ly",
}
SUSPICIOUS_KEYWORDS = (
    "login", "verify", "verification", "secure", "account",
    "update", "password", "signin", "bank", "payment", "wallet", "confirm",
)


def extract_urls(text: str) -> list[str]:
    return list(dict.fromkeys(URL_PATTERN.findall(text or "")))[:MAX_URLS]


def analyze_url(value: str) -> URLFinding:
    parsed_value = "http://" + value if value.lower().startswith("www.") else value
    reasons: list[str] = []
    points = 0
    domain = ""

    try:
        parsed = urlparse(parsed_value)
        scheme = parsed.scheme.lower()
        domain = (parsed.hostname or "").lower()
        query = parsed.query
        if not domain or scheme not in {"http", "https"}:
            raise ValueError("Invalid web URL")
    except ValueError:
        return URLFinding(
            url=value,
            risk="HIGH",
            reasons=["Invalid or malformed web URL"],
        )

    if scheme == "http":
        points += 10
        reasons.append("Uses HTTP instead of HTTPS")
    try:
        ipaddress.ip_address(domain)
        points += 35
        reasons.append("Uses an IP address instead of a domain")
    except ValueError:
        pass
    if len(value) > 150:
        points += 15
        reasons.append("Unusually long URL")
    if "@" in value:
        points += 25
        reasons.append("Contains an @ symbol")
    if domain.count(".") >= 4:
        points += 15
        reasons.append("Has an unusually deep subdomain")
    if any(domain.endswith(tld) for tld in SUSPICIOUS_TLDS):
        points += 20
        reasons.append("Uses a TLD frequently seen in abusive URLs")
    if domain in SHORTENERS:
        points += 25
        reasons.append("Uses a URL shortening service")
    if "%" in value:
        points += 10
        reasons.append("Contains percent-encoded characters")
    if domain.count("-") >= 3:
        points += 10
        reasons.append("Domain contains multiple hyphens")
    matching_keywords = [word for word in SUSPICIOUS_KEYWORDS if word in value.lower()]
    if matching_keywords:
        points += 10
        reasons.append("Contains security-sensitive wording")
    if len(query) > 100:
        points += 10
        reasons.append("Has a long query string")

    risk = "HIGH" if points >= 60 else "MEDIUM" if points >= 30 else "LOW"
    return URLFinding(url=value, domain=domain, risk=risk, reasons=reasons)


def analyze_urls(text: str) -> URLAnalysis:
    findings = [analyze_url(url) for url in extract_urls(text)]
    if not findings:
        return URLAnalysis(url_count=0, overall_risk="NONE", urls=[])

    risk_rank = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}
    overall_risk = max(findings, key=lambda finding: risk_rank[finding.risk]).risk
    return URLAnalysis(
        url_count=len(findings),
        overall_risk=overall_risk,
        urls=findings,
    )
