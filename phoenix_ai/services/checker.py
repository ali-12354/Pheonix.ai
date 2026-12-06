from __future__ import annotations

import re
from dataclasses import dataclass
import html
from ipaddress import ip_address
from urllib.parse import urlparse

from flask import current_app

from ..config import Config
from ..ml.features import build_model_input, extract_signal_features
from ..ml.runtime import predict_risk
from ..rag.retrieval import retrieve_supporting_context
from ..security import SanitizedInput, hash_text, normalize_input
from .google_safe_browsing import lookup_url as lookup_google_safe_browsing
from .virustotal import lookup_url_report

SUSPICIOUS_KEYWORDS = (
    "verify your account",
    "urgent",
    "password",
    "invoice",
    "login",
    "reset",
    "confirm",
)

URL_PATTERN = re.compile(r"https?://[^\s<>'\"]+", re.IGNORECASE)


@dataclass(frozen=True)
class CheckResult:
    verdict: str
    confidence_score: float
    signals: list[str]
    normalized_input: str
    extracted_urls: list[str]
    input_hash: str
    prompt_injection_flagged: bool
    rag_context: list[str]


def extract_urls_from_text(value: str) -> list[str]:
    return list(dict.fromkeys(URL_PATTERN.findall(value)))


def _host_looks_like_ip(hostname: str) -> bool:
    try:
        ip_address(hostname)
        return True
    except ValueError:
        return False


def _count_subdomains(hostname: str) -> int:
    parts = hostname.split(".")
    return max(len(parts) - 2, 0)


def _keyword_hits(value: str) -> list[str]:
    lowered = value.lower()
    return [keyword for keyword in SUSPICIOUS_KEYWORDS if keyword in lowered]


def _score_url(url: str) -> tuple[float, list[str]]:
    parsed = urlparse(url)
    signals: list[str] = []
    score = 0.0

    if parsed.scheme.lower() != "https":
        score += 0.2
        signals.append("URL does not use HTTPS")

    if _host_looks_like_ip(parsed.hostname or ""):
        score += 0.35
        signals.append("URL uses an IP address instead of a domain name")

    subdomain_count = _count_subdomains(parsed.hostname or "")
    if subdomain_count >= 3:
        score += 0.15
        signals.append("URL has many subdomains")

    if len(url) > 80:
        score += 0.1
        signals.append("URL is unusually long")

    keywords = _keyword_hits(url)
    if keywords:
        score += 0.25
        signals.append(f"Suspicious keywords detected: {', '.join(keywords)}")

    verdict = "safe"
    if score >= 0.55:
        verdict = "malicious"
    elif score >= 0.2:
        verdict = "suspicious"

    return min(score, 0.99), signals, verdict


def _score_text(value: str, extracted_urls: list[str], prompt_injection_flagged: bool) -> tuple[float, list[str], str]:
    signals: list[str] = []
    score = 0.0

    keywords = _keyword_hits(value)
    if keywords:
        score += 0.2
        signals.append(f"Suspicious language detected: {', '.join(keywords)}")

    if extracted_urls:
        score += 0.15
        signals.append(f"Found {len(extracted_urls)} embedded URL(s)")

    if prompt_injection_flagged:
        score += 0.25
        signals.append("Potential prompt injection language detected")

    verdict = "safe"
    if score >= 0.45:
        verdict = "malicious"
    elif score >= 0.15:
        verdict = "suspicious"

    return min(score, 0.99), signals, verdict


def _blend_with_model(normalized_input: str, heuristic_score: float, signals: list[str]) -> tuple[float, list[str]]:
    prediction = predict_risk(normalized_input, artifact_path=Config.MODEL_ARTIFACT_PATH)
    if prediction is None:
        return heuristic_score, signals

    blended_score = min((heuristic_score * 0.65) + (prediction.probability * 0.35), 0.99)
    signals = signals + [f"ML model phishing probability: {prediction.probability:.2f}"]
    return blended_score, signals


def _blend_with_rag(normalized_input: str, signals: list[str]) -> tuple[list[str], list[str]]:
    retrieval = retrieve_supporting_context(normalized_input, top_k=5)
    if not retrieval.documents:
        return signals, []

    rag_signals = [f"RAG match {index + 1}: {document}" for index, document in enumerate(retrieval.documents)]
    return signals + ["Retrieved phishing-pattern context from knowledge base"], rag_signals


def _blend_with_virustotal(input_value: str, input_type: str, score: float, signals: list[str]) -> tuple[float, list[str]]:
    if current_app.testing:
        return score, signals
    api_key = current_app.config.get("VIRUSTOTAL_API_KEY", "")
    if not api_key:
        return score, signals

    candidates = extract_urls_from_text(input_value)
    if input_type == "url":
        candidates = [input_value.strip()]
    if not candidates:
        return score, signals

    url = html.unescape(candidates[0]).rstrip(".,;:!?)]}")
    report = lookup_url_report(url, api_key)
    if report.status == "not_found":
        return score, signals + ["VirusTotal has no existing report for this URL; no new scan was submitted"]
    if report.status == "rate_limited":
        return score, signals + ["VirusTotal lookup is rate limited; local analysis was used"]
    if report.status == "unauthorized":
        return score, signals + ["VirusTotal rejected the configured API key; local analysis was used"]
    if report.status != "report":
        return score, signals + ["VirusTotal was unavailable; local analysis was used"]

    total = report.malicious + report.suspicious + report.harmless + report.undetected
    signals = signals + [
        f"VirusTotal report: {report.malicious} malicious, {report.suspicious} suspicious, "
        f"{report.harmless} harmless detections across {total} reporting engines"
    ]
    if report.malicious >= 3:
        score = max(score, 0.75)
    elif report.malicious or report.suspicious:
        score = max(score, 0.35)
    return score, signals


def _blend_with_google_safe_browsing(input_value: str, input_type: str, score: float, signals: list[str]) -> tuple[float, list[str]]:
    if current_app.testing:
        return score, signals
    api_key = current_app.config.get("GOOGLE_SAFE_BROWSING_API_KEY", "")
    if not api_key:
        return score, signals

    candidates = extract_urls_from_text(input_value)
    if input_type == "url":
        candidates = [input_value.strip()]
    if not candidates:
        return score, signals

    url = html.unescape(candidates[0]).rstrip(".,;:!?)]}")
    result = lookup_google_safe_browsing(url, api_key)
    if result.status == "match":
        kinds = ", ".join(result.threat_types)
        return max(score, 0.80), signals + [
            f"Google Safe Browsing reports a threat match ({kinds}). This signal can be incomplete or incorrect; see the Google Safe Browsing Advisory."
        ]
    if result.status == "clear":
        return score, signals + ["Google Safe Browsing found no threat-list match for this URL; this does not guarantee the URL is safe"]
    if result.status == "rate_limited":
        return score, signals + ["Google Safe Browsing lookup is rate limited; local analysis was used"]
    if result.status == "unauthorized":
        return score, signals + ["Google Safe Browsing rejected the request (HTTP 401/403); check that the API is enabled and the key's restrictions allow server-side use. Local analysis was used"]
    return score, signals + ["Google Safe Browsing was unavailable; local analysis was used"]


def make_result_from_cached_verdict(*, normalized_input: str, input_hash: str, cached_verdict, input_type: str) -> CheckResult:
    return CheckResult(
        verdict=cached_verdict.verdict,
        confidence_score=cached_verdict.confidence_score,
        signals=list(cached_verdict.signals) + ["Served from verdict cache"],
        normalized_input=normalized_input,
        extracted_urls=list(cached_verdict.extracted_urls),
        input_hash=input_hash,
        prompt_injection_flagged=cached_verdict.prompt_injection_flagged,
        rag_context=list(cached_verdict.rag_context),
    )


def analyze_submission(input_value: str, input_type: str, *, url_limit: int, text_limit: int) -> CheckResult:
    if input_type not in {"url", "email"}:
        raise ValueError("input_type must be either 'url' or 'email'")

    limit = url_limit if input_type == "url" else text_limit
    sanitized: SanitizedInput = normalize_input(input_value, input_type, limit=limit)
    extracted_urls = [url for url in extract_urls_from_text(sanitized.value) if url.lower().startswith(("http://", "https://"))]

    if input_type == "url":
        score, signals, verdict = _score_url(sanitized.value)
    else:
        score, signals, verdict = _score_text(sanitized.value, extracted_urls, sanitized.flagged_prompt_injection)

    score, signals = _blend_with_model(sanitized.value, score, signals)
    score, signals = _blend_with_virustotal(input_value, input_type, score, signals)
    score, signals = _blend_with_google_safe_browsing(input_value, input_type, score, signals)
    signals, rag_context = _blend_with_rag(sanitized.value, signals)

    if score >= 0.55:
        verdict = "malicious"
    elif score >= 0.2:
        verdict = "suspicious"
    else:
        verdict = "safe"

    if sanitized.flagged_prompt_injection and "Potential prompt injection language detected" not in signals:
        signals.append("Potential prompt injection language detected")

    if not signals:
        signals.append("No high-risk heuristics triggered")

    return CheckResult(
        verdict=verdict,
        confidence_score=score,
        signals=signals,
        normalized_input=sanitized.value,
        extracted_urls=extracted_urls,
        input_hash=hash_text(sanitized.value),
        prompt_injection_flagged=sanitized.flagged_prompt_injection,
        rag_context=rag_context,
    )
