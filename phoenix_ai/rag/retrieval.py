from __future__ import annotations

from dataclasses import dataclass

from .knowledge_base import default_knowledge_base


@dataclass(frozen=True)
class RetrievalResult:
    documents: list[str]
    sources: list[dict[str, str]]
    distance_scores: list[float]


def retrieve_supporting_context(query: str, *, top_k: int = 5) -> RetrievalResult:
    collection = default_knowledge_base()
    result = collection.query(query_texts=[query], n_results=top_k)
    documents = result.get("documents", [[]])[0] or []
    metadatas = result.get("metadatas", [[]])[0] or []
    distances = result.get("distances", [[]])[0] or []
    return RetrievalResult(
        documents=documents,
        sources=[metadata or {} for metadata in metadatas],
        distance_scores=[float(distance) for distance in distances],
    )
