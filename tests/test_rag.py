import tempfile
import unittest
import shutil
from pathlib import Path

from phoenix_ai.rag.knowledge_base import KnowledgeDocument, build_document_id, reset_knowledge_base_cache, seed_knowledge_base
from phoenix_ai.rag.retrieval import retrieve_supporting_context


class RagTests(unittest.TestCase):
    def test_seed_and_retrieve_context(self) -> None:
        temp_dir = Path(tempfile.mkdtemp())
        from phoenix_ai.rag import knowledge_base as kb_module

        original_dir = kb_module.KNOWLEDGE_BASE_DIR
        kb_module.KNOWLEDGE_BASE_DIR = temp_dir / "rag"
        try:
            inserted = seed_knowledge_base(
                [
                    KnowledgeDocument(
                        document_id=build_document_id("seed", "phishing", "verify your account now"),
                        text="verify your account now",
                        source="seed",
                        label="phishing",
                    )
                ]
            )
            self.assertEqual(inserted, 1)

            retrieval = retrieve_supporting_context("verify your account now", top_k=3)
            self.assertGreaterEqual(len(retrieval.documents), 1)
        finally:
            reset_knowledge_base_cache()
            kb_module.KNOWLEDGE_BASE_DIR = original_dir
            shutil.rmtree(temp_dir, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
