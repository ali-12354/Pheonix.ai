from __future__ import annotations

import re
from dataclasses import dataclass
from ipaddress import ip_address
from urllib.parse import parse_qsl, unquote, urlparse

from flask import current_app
import tldextract

from ..config import Config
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
SOURCE_STATUS_PREFIX = "__source_status__:"
MAX_EXTERNAL_URL_LOOKUPS = 3
_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())
REDIRECT_PARAMETER_NAMES = {
    "continue",
    "dest",
    "destination",
    "goto",
    "next",
    "redirect",
    "redirect_uri",
    "redirect_url",
    "return",
    "return_to",
    "returnurl",
    "target",
    "to",
    "u",
    "url",
}


@dataclass(frozen=True)
class CheckResult:
    verdict: str
    risk_score: float
    signals: list[str]
    diagnostics: list[str]
    normalized_input: str
    extracted_urls: list[str]
    input_hash: str
    prompt_injection_flagged: bool
    rag_context: list[str]

    @property
    def persisted_signals(self) -> list[str]:
        return self.signals + [f"{SOURCE_STATUS_PREFIX}{item}" for item in self.diagnostics]


def extract_urls_from_text(value: str) -> list[str]:
    urls = (url.rstrip(".,;:!?)]}") for url in URL_PATTERN.findall(value))
    return list(dict.fromkeys(url for url in urls if url))


def _extract_redirect_targets(url: str) -> list[str]:
    try:
        parsed = urlparse(url)
        source_host = (parsed.hostname or "").lower()
        query_items = parse_qsl(parsed.query, keep_blank_values=False)
    except ValueError:
        return []

    targets: list[str] = []
    for key, value in query_items:
        if key.lower() not in REDIRECT_PARAMETER_NAMES:
            continue
        candidate = value.strip()
        if not candidate.lower().startswith(("http://", "https://", "//")):
            candidate = unquote(candidate)
        if candidate.startswith("//"):
            candidate = f"{parsed.scheme}:{candidate}"
        try:
            target = urlparse(candidate)
            target_host = (target.hostname or "").lower()
        except ValueError:
            continue
        if target.scheme.lower() in {"http", "https"} and target_host and target_host != source_host:
            targets.append(candidate)
    return list(dict.fromkeys(targets))


def _expand_redirect_targets(urls: list[str]) -> list[str]:
    expanded = list(urls)
    for url in urls:
        expanded.extend(_extract_redirect_targets(url))
    return list(dict.fromkeys(expanded))


def split_source_status(signals: list[str]) -> tuple[list[str], list[str]]:
    visible_signals: list[str] = []
    diagnostics: list[str] = []
    legacy_status_prefixes = (
        "ML model phishing probability:",
        "Retrieved phishing-pattern context",
        "VirusTotal has no existing report",
        "VirusTotal lookup is rate limited",
        "VirusTotal rejected",
        "VirusTotal was unavailable",
        "Google Safe Browsing found no threat-list match",
        "Google Safe Browsing lookup is rate limited",
        "Google Safe Browsing rejected",
        "Google Safe Browsing was unavailable",
    )
    for signal in signals:
        if signal.startswith(SOURCE_STATUS_PREFIX):
            diagnostics.append(signal[len(SOURCE_STATUS_PREFIX):])
        elif signal.startswith(legacy_status_prefixes):
            diagnostics.append(signal)
        else:
            visible_signals.append(signal)
    return visible_signals, diagnostics


def _host_looks_like_ip(hostname: str) -> bool:
    try:
        ip_address(hostname)
        return True
    except ValueError:
        return False


def _is_reserved_or_nonpublic_url(url: str) -> bool:
    try:
        hostname = (urlparse(url).hostname or "").rstrip(".").lower()
    except ValueError:
        return True
    if not hostname:
        return True
    reserved_domains = ("example.com", "example.net", "example.org")
    if hostname.endswith((".test", ".example", ".invalid", ".localhost")) or any(
        hostname == domain or hostname.endswith(f".{domain}") for domain in reserved_domains
    ):
        return True
    try:
        address = ip_address(hostname)
    except ValueError:
        return False
    return address.is_private or address.is_reserved or address.is_loopback or address.is_link_local


def _count_subdomains(hostname: str) -> int:
    if not hostname:
        return 0
    try:
        ip_address(hostname)
        return 0
    except ValueError:
        pass
    try:
        normalized_hostname = hostname.encode("idna").decode("ascii")
    except UnicodeError:
        normalized_hostname = hostname
    extracted = _TLD_EXTRACTOR(normalized_hostname)
    return len(extracted.subdomain.split(".")) if extracted.subdomain else 0


def _keyword_hits(value: str) -> list[str]:
    lowered = value.lower()
    return [keyword for keyword in SUSPICIOUS_KEYWORDS if keyword in lowered]


def _score_url(url: str, *, inspect_redirects: bool = True) -> tuple[float, list[str]]:
    try:
        parsed = urlparse(url)
    except ValueError:
        return 0.2, ["URL could not be parsed reliably"]
    signals: list[str] = []
    score = 0.0

    if parsed.scheme.lower() != "https":
        score += 0.2
        signals.append("URL does not use HTTPS")

    hostname = parsed.hostname or ""
    if not hostname:
        return 0.2, ["URL does not contain a valid host"]

    if _host_looks_like_ip(hostname):
        score += 0.35
        address = ip_address(hostname)
        if address.is_private or address.is_reserved or address.is_loopback:
            signals.append(f"URL host is the non-public IP address {hostname}, often used in private or test environments")
        else:
            signals.append(f"URL host is the IP address {hostname}, rather than a domain name")

    if _is_reserved_or_nonpublic_url(url):
        signals.append("URL uses a reserved test or non-public destination; live reputation cannot be inferred")

    try:
        ascii_hostname = hostname.encode("idna").decode("ascii")
    except UnicodeError:
        ascii_hostname = ""
    if ascii_hostname != hostname:
        signals.append(
            f"Hostname normalizes to {ascii_hostname} using internationalized domain encoding; inspect it for look-alike characters"
        )
    elif any(label.startswith("xn--") for label in hostname.lower().split(".")):
            signals.append(
                f"Hostname {hostname} uses punycode (internationalized domain encoding); inspect it for look-alike characters"
            )

    if parsed.username is not None or parsed.password is not None:
        score += 0.2
        signals.append(
            f"URL contains user information before the actual host ({hostname}), which can disguise the destination"
        )

    subdomain_count = _count_subdomains(hostname)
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

    if inspect_redirects:
        for target_url in _extract_redirect_targets(url):
            target_score, target_signals = _score_url(target_url, inspect_redirects=False)
            target_host = urlparse(target_url).hostname
            signals.append(f"Redirect parameter points to external host {target_host}")
            signals.extend(f"Redirect target: {signal}" for signal in target_signals)
            score = max(score, target_score)

    return min(score, 0.99), signals


def _score_text(value: str, prompt_injection_flagged: bool) -> tuple[float, list[str]]:
    signals: list[str] = []
    score = 0.0

    keywords = _keyword_hits(value)
    if keywords:
        score += 0.2
        signals.append(f"Suspicious language detected: {', '.join(keywords)}")

    if prompt_injection_flagged:
        score += 0.25
        signals.append("Potential prompt injection language detected")

    return min(score, 0.99), signals


def _blend_with_model(
    normalized_input: str,
    heuristic_score: float,
) -> tuple[float, list[str], list[str], bool]:
    prediction = predict_risk(normalized_input, artifact_path=Config.MODEL_ARTIFACT_PATH)
    if prediction is None:
        return heuristic_score, [], ["ML model is unavailable; heuristic analysis was used"], False

    blended_score = min((heuristic_score * 0.65) + (prediction.probability * 0.35), 0.99)
    model_signals = (
        [f"ML model produced an elevated uncalibrated phishing score of {prediction.probability:.2f}"]
        if blended_score >= 0.2
        else []
    )
    return blended_score, model_signals, [], True


def _blend_with_rag(normalized_input: str) -> list[str]:
    retrieval = retrieve_supporting_context(normalized_input, top_k=5)
    if not retrieval.documents:
        return []
    return [f"RAG match {index + 1}: {document}" for index, document in enumerate(retrieval.documents)]


def _candidate_urls(input_value: str, input_type: str) -> list[str]:
    candidates = [input_value.strip()] if input_type == "url" else extract_urls_from_text(input_value)
    cleaned = [url.rstrip(".,;:!?)]}") for url in candidates if url.strip()]
    return _expand_redirect_targets(cleaned)


def _filter_external_candidates(candidates: list[str], provider: str) -> tuple[list[str], list[str]]:
    eligible = [url for url in candidates if not _is_reserved_or_nonpublic_url(url)]
    skipped_count = len(candidates) - len(eligible)
    diagnostics = (
        [f"{provider} skipped {skipped_count} reserved, non-public, or malformed destination(s)"]
        if skipped_count
        else []
    )
    return eligible, diagnostics


def _blend_with_virustotal(
    input_value: str,
    input_type: str,
    score: float,
) -> tuple[float, list[str], list[str], bool, bool]:
    if current_app.testing:
        return score, [], [], False, False
    candidates = _candidate_urls(input_value, input_type)
    if not candidates:
        return score, [], [], False, False
    candidates, diagnostics = _filter_external_candidates(candidates, "VirusTotal")
    if not candidates:
        return score, [], diagnostics, False, False

    api_key = current_app.config.get("VIRUSTOTAL_API_KEY", "")
    if not api_key:
        return score, [], diagnostics + ["VirusTotal is not configured; no reputation lookup was performed"], False, False

    evidence: list[str] = []
    if len(candidates) > MAX_EXTERNAL_URL_LOOKUPS:
        diagnostics.append(f"VirusTotal checked only the first {MAX_EXTERNAL_URL_LOOKUPS} of {len(candidates)} URLs")
    confirmed_threat = False
    assessed = False
    for url in candidates[:MAX_EXTERNAL_URL_LOOKUPS]:
        report = lookup_url_report(url, api_key)
        if report.status == "not_found":
            diagnostics.append("VirusTotal has no existing report for one or more URLs; no new scan was submitted")
            continue
        if report.status == "rate_limited":
            diagnostics.append("VirusTotal lookup is rate limited; local analysis was used")
            continue
        if report.status == "unauthorized":
            diagnostics.append("VirusTotal rejected the configured API key; local analysis was used")
            continue
        if report.status != "report":
            diagnostics.append("VirusTotal was unavailable; local analysis was used")
            continue

        total = report.malicious + report.suspicious + report.harmless + report.undetected
        assessed = total > 0
        if report.malicious or report.suspicious:
            evidence.append(
                f"VirusTotal report: {report.malicious} malicious and {report.suspicious} suspicious "
                f"detections across {total} reporting engines"
            )
        else:
            diagnostics.append(
                f"VirusTotal returned a report with no malicious or suspicious detections across {total} engines; "
                "this does not guarantee safety"
                if total
                else "VirusTotal returned an empty report; no reputation evidence was available"
            )
        if report.malicious >= 3:
            score = max(score, 0.75)
            confirmed_threat = True
        elif report.malicious or report.suspicious:
            score = max(score, 0.35)

    return score, evidence, diagnostics, confirmed_threat, assessed


def _blend_with_google_safe_browsing(
    input_value: str,
    input_type: str,
    score: float,
) -> tuple[float, list[str], list[str], bool, bool]:
    if current_app.testing:
        return score, [], [], False, False
    candidates = _candidate_urls(input_value, input_type)
    if not candidates:
        return score, [], [], False, False
    candidates, diagnostics = _filter_external_candidates(candidates, "Google Safe Browsing")
    if not candidates:
        return score, [], diagnostics, False, False

    api_key = current_app.config.get("GOOGLE_SAFE_BROWSING_API_KEY", "")
    if not api_key:
        return score, [], diagnostics + ["Google Safe Browsing is not configured; no threat-list lookup was performed"], False, False

    evidence: list[str] = []
    if len(candidates) > MAX_EXTERNAL_URL_LOOKUPS:
        diagnostics.append(f"Google Safe Browsing checked only the first {MAX_EXTERNAL_URL_LOOKUPS} of {len(candidates)} URLs")
    confirmed_threat = False
    assessed = False
    for url in candidates[:MAX_EXTERNAL_URL_LOOKUPS]:
        result = lookup_google_safe_browsing(url, api_key)
        if result.status == "match":
            kinds = ", ".join(result.threat_types)
            score = max(score, 0.80)
            evidence.append(
                f"Google Safe Browsing reports a threat match ({kinds}); see the Google Safe Browsing Advisory"
            )
            confirmed_threat = True
            assessed = True
        elif result.status == "clear":
            diagnostics.append(
                "Google Safe Browsing found no threat-list match; this does not guarantee the URL is safe"
            )
            assessed = True
        elif result.status == "rate_limited":
            diagnostics.append("Google Safe Browsing lookup is rate limited; local analysis was used")
        elif result.status == "unauthorized":
            diagnostics.append(
                "Google Safe Browsing rejected the request (HTTP 401/403); check server-side API configuration"
            )
        else:
            diagnostics.append("Google Safe Browsing was unavailable; local analysis was used")
    return score, evidence, diagnostics, confirmed_threat, assessed


def make_result_from_cached_verdict(*, normalized_input: str, input_hash: str, cached_verdict) -> CheckResult:
    signals, diagnostics = split_source_status(list(cached_verdict.signals))
    signals.append("Served from verdict cache")
    return CheckResult(
        verdict=cached_verdict.verdict,
        risk_score=cached_verdict.risk_score,
        signals=signals,
        diagnostics=diagnostics,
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
    submission_urls = (
        [sanitized.value]
        if input_type == "url"
        else [url for url in extract_urls_from_text(sanitized.value) if url.lower().startswith(("http://", "https://"))]
    )
    extracted_urls = _expand_redirect_targets(submission_urls)

    if input_type == "url":
        score, signals = _score_url(sanitized.value)
    else:
        message_body = URL_PATTERN.sub(" ", sanitized.value)
        score, signals = _score_text(message_body, sanitized.flagged_prompt_injection)
        for index, url in enumerate(submission_urls, start=1):
            url_score, url_signals = _score_url(url)
            score = max(score, url_score)
            signals.extend(f"Embedded URL {index}: {signal}" for signal in url_signals)

    if input_type == "url" and _is_reserved_or_nonpublic_url(sanitized.value):
        model_signals = []
        model_diagnostics = ["ML model skipped for reserved or non-public destination; local URL indicators were used"]
        model_available = False
    else:
        score, model_signals, model_diagnostics, model_available = _blend_with_model(sanitized.value, score)
    signals.extend(model_signals)
    vt_score, vt_signals, vt_diagnostics, vt_confirmed, vt_assessed = _blend_with_virustotal(
        input_value, input_type, score
    )
    gsb_score, gsb_signals, gsb_diagnostics, gsb_confirmed, gsb_assessed = _blend_with_google_safe_browsing(
        input_value, input_type, vt_score
    )
    score = gsb_score
    signals.extend(vt_signals)
    signals.extend(gsb_signals)
    diagnostics = model_diagnostics + vt_diagnostics + gsb_diagnostics
    rag_context = _blend_with_rag(sanitized.value)

    if vt_confirmed or gsb_confirmed:
        verdict = "malicious"
    elif score >= 0.2:
        verdict = "suspicious"
    elif not model_available and not (vt_assessed or gsb_assessed):
        verdict = "inconclusive"
    else:
        verdict = "safe"

    if sanitized.flagged_prompt_injection and "Potential prompt injection language detected" not in signals:
        signals.append("Potential prompt injection language detected")

    return CheckResult(
        verdict=verdict,
        risk_score=score,
        signals=signals,
        diagnostics=diagnostics,
        normalized_input=sanitized.value,
        extracted_urls=extracted_urls,
        input_hash=hash_text(sanitized.value),
        prompt_injection_flagged=sanitized.flagged_prompt_injection,
        rag_context=rag_context,
    )
