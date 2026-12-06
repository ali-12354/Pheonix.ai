from __future__ import annotations

import re

from nltk.tokenize import wordpunct_tokenize


URL_PATTERN = re.compile(r"https?://[^\s<>'\"]+", re.IGNORECASE)


def detect_conversation_intent(message: str) -> str | None:
    """Recognize a small set of short, non-analysis messages without model data downloads."""
    tokens = [token.casefold() for token in wordpunct_tokenize(message) if token.isalnum()]
    if not tokens or len(tokens) > 8:
        return None

    phrase = " ".join(tokens)
    if phrase in {
        "hi", "hello", "hey", "howdy", "hi there", "hello there", "hey there",
        "good morning", "good afternoon", "good evening", "how are you",
        "how are you doing", "how s it going", "what s up",
    }:
        return "greeting"
    if phrase in {"thanks", "thank you", "thanks a lot", "thank you very much", "appreciate it"}:
        return "thanks"
    return None


def should_scan_message(message: str, requested_type: str) -> bool:
    """Separate scan submissions from ordinary conversation in auto mode."""
    if requested_type in {"url", "email"}:
        return True
    if URL_PATTERN.search(message):
        return True

    tokens = [token.casefold() for token in wordpunct_tokenize(message) if token.isalnum()]
    if not tokens:
        return False

    scan_commands = {"scan", "analyze", "analyse", "check", "inspect", "classify"}
    scan_targets = {"url", "link", "email", "message", "text", "phishing", "phish", "scam"}
    if scan_commands.intersection(tokens) and scan_targets.intersection(tokens):
        return True
    if {"phishing", "phish", "malware"}.intersection(tokens) and len(tokens) > 5:
        return True

    question_starters = {"who", "what", "when", "where", "why", "how", "can", "could", "should", "would", "is", "are", "do", "does"}
    if message.rstrip().endswith("?") or tokens[0] in question_starters:
        return False

    suspicious_content_terms = {"verify", "urgent", "password", "invoice", "login", "reset", "confirm", "otp", "suspended", "wire"}
    return len(tokens) >= 4 and bool(suspicious_content_terms.intersection(tokens))
