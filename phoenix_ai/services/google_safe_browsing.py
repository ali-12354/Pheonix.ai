from __future__ import annotations

from dataclasses import dataclass

import requests


GOOGLE_SAFE_BROWSING_URLS_ENDPOINT = "https://safebrowsing.googleapis.com/v5/urls:search"


@dataclass(frozen=True)
class GoogleSafeBrowsingLookup:
    status: str
    threat_types: tuple[str, ...] = ()


def lookup_url(url: str, api_key: str) -> GoogleSafeBrowsingLookup:
    """Look up one URL with Google Safe Browsing v5 (does not fetch the target URL)."""
    try:
        response = requests.get(
            GOOGLE_SAFE_BROWSING_URLS_ENDPOINT,
            params={"urls": url},
            headers={"accept": "application/json", "x-goog-api-key": api_key},
            timeout=(3.05, 8),
        )
    except requests.RequestException:
        return GoogleSafeBrowsingLookup(status="unavailable")

    if response.status_code == 429:
        return GoogleSafeBrowsingLookup(status="rate_limited")
    if response.status_code in {401, 403}:
        return GoogleSafeBrowsingLookup(status="unauthorized")
    if response.status_code != 200:
        return GoogleSafeBrowsingLookup(status="unavailable")

    try:
        threats = response.json().get("threats", [])
        threat_types = tuple(sorted({
            str(threat_type)
            for threat in threats
            for threat_type in (threat.get("threatTypes") or [])
            if isinstance(threat_type, str)
        }))
        return GoogleSafeBrowsingLookup(status="match" if threat_types else "clear", threat_types=threat_types)
    except (AttributeError, TypeError, ValueError):
        return GoogleSafeBrowsingLookup(status="unavailable")
