from __future__ import annotations

import base64
from dataclasses import dataclass

import requests


@dataclass(frozen=True)
class VirusTotalLookup:
    status: str
    malicious: int = 0
    suspicious: int = 0
    harmless: int = 0
    undetected: int = 0


def lookup_url_report(url: str, api_key: str) -> VirusTotalLookup:
    """Fetch an existing VirusTotal v3 URL report; never submit a new URL."""
    identifier = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")
    try:
        response = requests.get(
            f"https://www.virustotal.com/api/v3/urls/{identifier}",
            headers={"x-apikey": api_key, "accept": "application/json"},
            timeout=(3.05, 8),
        )
    except requests.RequestException:
        return VirusTotalLookup(status="unavailable")

    if response.status_code == 404:
        return VirusTotalLookup(status="not_found")
    if response.status_code == 429:
        return VirusTotalLookup(status="rate_limited")
    if response.status_code in {401, 403}:
        return VirusTotalLookup(status="unauthorized")
    if response.status_code != 200:
        return VirusTotalLookup(status="unavailable")

    try:
        stats = response.json()["data"]["attributes"]["last_analysis_stats"]
        return VirusTotalLookup(
            status="report",
            malicious=max(0, int(stats.get("malicious", 0))),
            suspicious=max(0, int(stats.get("suspicious", 0))),
            harmless=max(0, int(stats.get("harmless", 0))),
            undetected=max(0, int(stats.get("undetected", 0))),
        )
    except (KeyError, TypeError, ValueError):
        return VirusTotalLookup(status="unavailable")
