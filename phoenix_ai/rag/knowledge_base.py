from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

import chromadb
from chromadb.api.shared_system_client import SharedSystemClient

from ..config import BASE_DIR


KNOWLEDGE_BASE_DIR = BASE_DIR / "instance" / "rag"
COLLECTION_NAME = "phishing_knowledge"


@dataclass(frozen=True)
class KnowledgeDocument:
    document_id: str
    text: str
    source: str
    label: str


def build_document_id(source: str, label: str, text: str) -> str:
    normalized = " ".join(text.split()).strip().lower()
    digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:16]
    return f"{source}:{label}:{digest}"


def default_knowledge_base() -> chromadb.Collection:
    KNOWLEDGE_BASE_DIR.mkdir(parents=True, exist_ok=True)
    client = chromadb.PersistentClient(path=str(KNOWLEDGE_BASE_DIR))
    return client.get_or_create_collection(name=COLLECTION_NAME)


def seed_knowledge_base(documents: Iterable[KnowledgeDocument]) -> int:
    collection = default_knowledge_base()
    payload = list(documents)
    if not payload:
        return 0

    existing_ids = set(collection.get(include=[]).get("ids", []))
    new_documents = [doc for doc in payload if doc.document_id not in existing_ids]
    if not new_documents:
        return 0

    collection.add(
        ids=[doc.document_id for doc in new_documents],
        documents=[doc.text for doc in new_documents],
        metadatas=[{"source": doc.source, "label": doc.label} for doc in new_documents],
    )
    return len(new_documents)


def reset_knowledge_base_cache() -> None:
    SharedSystemClient.clear_system_cache()

