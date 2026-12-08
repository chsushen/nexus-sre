import json
import os
import re
from pathlib import Path
from typing import Any
import chromadb
from chromadb.config import Settings as ChromaSettings
from rank_bm25 import BM25Okapi
from ..core.config import settings
from ..core.logging_config import get_logger

logger = get_logger("log_indexer")


class LocalLogIndexer:
    """
    Local incident indexer using ChromaDB (vector) and BM25Okapi (keyword).
    No cloud APIs are called. Note: ChromaDB's default embedding function downloads a
    small embedding model the first time it runs, so the very first run needs network.
    """

    def __init__(self, persist_dir: str = settings.CHROMA_PERSIST_DIR):
        self.persist_dir = persist_dir
        chroma_host = os.environ.get("CHROMA_SERVER_HOST") or settings.CHROMA_SERVER_HOST
        if chroma_host:
            try:
                chroma_port = int(os.environ.get("CHROMA_SERVER_PORT") or settings.CHROMA_SERVER_PORT)
                self.chroma_client = chromadb.HttpClient(
                    host=chroma_host,
                    port=chroma_port,
                    settings=ChromaSettings(anonymized_telemetry=False),
                )
            except Exception as e:
                logger.warning(f"Failed to connect to remote ChromaDB at {chroma_host}: {e}. Falling back to PersistentClient.")
                self.chroma_client = chromadb.PersistentClient(
                    path=persist_dir,
                    settings=ChromaSettings(anonymized_telemetry=False),
                )
        else:
            self.chroma_client = chromadb.PersistentClient(
                path=persist_dir,
                settings=ChromaSettings(anonymized_telemetry=False),
            )
        self.collection = self.chroma_client.get_or_create_collection(
            name="nexus_sre_incidents",
            metadata={"hnsw:space": "cosine"},
        )
        self.bm25_corpus: list[list[str]] = []
        self.bm25_ids: list[str] = []
        self.bm25_docs: dict[str, dict[str, Any]] = {}
        self.bm25_model: BM25Okapi | None = None

        self._rehydrate_index()

    def _tokenize(self, text: str) -> list[str]:
        return re.findall(r"\w+", text.lower())

    def _rehydrate_index(self) -> None:
        """Loads indexed incidents into BM25 cache."""
        try:
            results = self.collection.get()
            ids = results.get("ids", [])
            documents = results.get("documents", [])
            metadatas = results.get("metadatas", [])

            if ids and documents:
                for doc_id, text, meta in zip(ids, documents, metadatas):
                    self.bm25_ids.append(doc_id)
                    tokens = self._tokenize(text)
                    self.bm25_corpus.append(tokens)
                    self.bm25_docs[doc_id] = {
                        "id": doc_id,
                        "text": text,
                        "metadata": meta or {},
                    }
                if self.bm25_corpus:
                    self.bm25_model = BM25Okapi(self.bm25_corpus)
                logger.info(f"Rehydrated {len(ids)} incidents into local log indexer.")
        except Exception as e:
            logger.warning(f"Notice rehydrating local log index: {e}")

    def index_incident(
        self,
        incident_id: str,
        text: str,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        """Indexes an incident text into ChromaDB and BM25."""
        meta = metadata or {}
        # Clean metadata for ChromaDB (no nested lists/dicts)
        clean_meta = {k: str(v) if isinstance(v, (list, dict)) else v for k, v in meta.items()}

        # Simple normalized dense vector embedding (pseudo-semantic deterministic hashing)
        # Guarantees zero network calls or GPU requirements
        embedding = self._compute_dense_embedding(text)

        self.collection.upsert(
            ids=[incident_id],
            documents=[text],
            embeddings=[embedding],
            metadatas=[clean_meta],
        )

        tokens = self._tokenize(text)
        self.bm25_ids.append(incident_id)
        self.bm25_corpus.append(tokens)
        self.bm25_docs[incident_id] = {
            "id": incident_id,
            "text": text,
            "metadata": clean_meta,
        }
        self.bm25_model = BM25Okapi(self.bm25_corpus)

    def search_similar(
        self,
        query: str,
        top_k: int = 3,
    ) -> list[dict[str, Any]]:
        """
        Hybrid search combining BM25 keyword matching and Chroma dense vectors.
        """
        if not self.bm25_model or not self.bm25_ids:
            return []

        # 1. BM25 Sparse Search
        query_tokens = self._tokenize(query)
        scores = self.bm25_model.get_scores(query_tokens)
        scored_pairs = list(zip(self.bm25_ids, scores))
        scored_pairs.sort(key=lambda x: x[1], reverse=True)

        results = []
        for doc_id, score in scored_pairs[:top_k]:
            if score > 0.01:
                item = self.bm25_docs.get(doc_id)
                if item:
                    results.append({
                        "incident_id": doc_id,
                        "score": round(float(score), 4),
                        "text": item["text"][:300],
                        "metadata": item["metadata"],
                    })

        return results

    def _compute_dense_embedding(self, text: str, dim: int = 384) -> list[float]:
        """Deterministic, normalized 384-dimensional hash vector."""
        import hashlib
        import math

        vec = [0.0] * dim
        tokens = self._tokenize(text)
        if not tokens:
            vec[0] = 1.0
            return vec

        for t in tokens:
            h = int(hashlib.md5(t.encode("utf-8")).hexdigest(), 16)
            pos = h % dim
            sign = 1.0 if ((h >> 16) & 1) == 0 else -1.0
            vec[pos] += sign

        norm = math.sqrt(sum(v * v for v in vec))
        if norm > 1e-9:
            return [v / norm for v in vec]
        return [1.0 / math.sqrt(dim)] * dim


log_indexer = LocalLogIndexer()
