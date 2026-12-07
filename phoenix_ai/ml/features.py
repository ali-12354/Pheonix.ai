from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from ipaddress import ip_address
from urllib.parse import urlparse

URL_PATTERN = re.compile(r"https?://[^\s<>'\"]+", re.IGNORECASE)
MAX_MODEL_INPUT_CHARS = 10_000
SUSPICIOUS_KEYWORDS = (
    "verify",
    "urgent",
    "password",
    "invoice",
    "login",
    "reset",
    "confirm",
    "update",
    "account",
)


@dataclass(frozen=True)
class SignalFeatures:
    text_length: int
    url_count: int
    max_url_length: int
    has_https: int
    has_http: int
    has_ip_host: int
    max_subdomains: int
    keyword_hits: int


def extract_urls(text: str) -> list[str]:
    return list(dict.fromkeys(URL_PATTERN.findall(text or "")))


def _looks_like_ip(hostname: str | None) -> int:
    if not hostname:
        return 0
    try:
        ip_address(hostname)
        return 1
    except ValueError:
        return 0


def _subdomain_count(hostname: str | None) -> int:
    if not hostname:
        return 0
    return max(len(hostname.split(".")) - 2, 0)


def _parse_url_safely(url: str):
    """Malformed dataset URLs should not interrupt feature extraction or training."""
    try:
        return urlparse(url)
    except ValueError:
        # urlparse raises for malformed bracketed hosts such as invalid IPv6 URLs.
        return None


def extract_signal_features(text: str) -> SignalFeatures:
    normalized = text or ""
    urls = extract_urls(normalized)
    parsed_urls = [_parse_url_safely(url) for url in urls]
    max_url_length = max((len(url) for url in urls), default=0)
    has_https = int("https://" in normalized.lower())
    has_http = int("http://" in normalized.lower())
    valid_parsed_urls = [parsed for parsed in parsed_urls if parsed is not None]
    has_ip_host = int(any(_looks_like_ip(parsed.hostname) for parsed in valid_parsed_urls))
    max_subdomains = max((_subdomain_count(parsed.hostname) for parsed in valid_parsed_urls), default=0)
    keyword_hits = sum(1 for keyword in SUSPICIOUS_KEYWORDS if keyword in normalized.lower())
    return SignalFeatures(
        text_length=len(normalized),
        url_count=len(urls),
        max_url_length=max_url_length,
        has_https=has_https,
        has_http=has_http,
        has_ip_host=has_ip_host,
        max_subdomains=max_subdomains,
        keyword_hits=keyword_hits,
    )


def feature_tokens(features: SignalFeatures) -> list[str]:
    return [
        f"TEXT_LEN_{min(features.text_length // 50, 40)}",
        f"URL_COUNT_{features.url_count}",
        f"MAX_URL_{min(features.max_url_length // 25, 20)}",
        f"HAS_HTTPS_{features.has_https}",
        f"HAS_HTTP_{features.has_http}",
        f"HAS_IP_HOST_{features.has_ip_host}",
        f"MAX_SUBDOMAINS_{features.max_subdomains}",
        f"KEYWORD_HITS_{features.keyword_hits}",
    ]


def build_model_input(text: str) -> str:
    normalized = (text or "")[:MAX_MODEL_INPUT_CHARS]
    features = extract_signal_features(normalized)
    return f"{normalized} {' '.join(feature_tokens(features))}".strip()
