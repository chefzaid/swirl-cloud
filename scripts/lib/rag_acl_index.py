#!/usr/bin/env python3
"""Access-controlled RAG Documents-as-a-Service index with pgvector DDL & strict source ACLs (TODO §58)."""

from __future__ import annotations

import math
import re
from collections import Counter

ALLOWED_SOURCE_TYPES = frozenset({"bucket", "gitlab-wiki", "odoo"})
TOKEN_RE = re.compile(r"[a-z0-9]{2,}")

PGVECTOR_SCHEMA_SQL = """
CREATE EXTENSION IF NOT EXISTS vector;

CREATE TABLE IF NOT EXISTS rag_document_chunks (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    doc_id TEXT NOT NULL,
    source_type TEXT NOT NULL,
    source_uri TEXT NOT NULL,
    chunk_idx INTEGER NOT NULL,
    allowed_groups TEXT[] NOT NULL,
    content TEXT NOT NULL,
    embedding vector(1024) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (org_id, project_id, doc_id, chunk_idx)
);

CREATE INDEX IF NOT EXISTS idx_rag_chunks_acl ON rag_document_chunks USING GIN (allowed_groups);
CREATE INDEX IF NOT EXISTS idx_rag_chunks_scope ON rag_document_chunks (org_id, project_id);
CREATE INDEX IF NOT EXISTS idx_rag_chunks_embedding ON rag_document_chunks USING hnsw (embedding vector_cosine_ops);
""".strip()


class RagAclError(ValueError):
    """Raised when document ingestion or query violates ACL or source policy."""


def _tokenize(text: str) -> Counter[str]:
    return Counter(TOKEN_RE.findall(text.lower()))


def _cosine(a: Counter[str], b: Counter[str]) -> float:
    if not a or not b:
        return 0.0
    common = set(a) & set(b)
    if not common:
        return 0.0
    dot = sum(a[k] * b[k] for k in common)
    na = math.sqrt(sum(v * v for v in a.values()))
    nb = math.sqrt(sum(v * v for v in b.values()))
    return dot / (na * nb) if na and nb else 0.0


def chunk_text(text: str, *, chunk_words: int = 80, overlap_words: int = 15) -> list[str]:
    if isinstance(chunk_words, bool) or not isinstance(chunk_words, int) or chunk_words < 1:
        raise RagAclError("chunk_words must be a positive integer")
    if isinstance(overlap_words, bool) or not isinstance(overlap_words, int) or overlap_words < 0 or overlap_words >= chunk_words:
        raise RagAclError("overlap_words must be an integer in [0, chunk_words)")
    words = text.split()
    if not words:
        return []
    if len(words) <= chunk_words:
        return [" ".join(words)]
    step = max(1, chunk_words - overlap_words)
    chunks: list[str] = []
    for start in range(0, len(words), step):
        part = words[start : start + chunk_words]
        if part:
            chunks.append(" ".join(part))
        if start + chunk_words >= len(words):
            break
    return chunks


def _normalize_groups(raw_groups: set[str] | list[str] | frozenset[str] | tuple[str, ...], field: str) -> frozenset[str]:
    if isinstance(raw_groups, (str, bytes)) or not isinstance(raw_groups, (set, frozenset, list, tuple)):
        raise RagAclError(f"{field} must be a collection of group strings, never a bare string")
    cleaned: set[str] = set()
    for g in raw_groups:
        if not isinstance(g, str):
            raise RagAclError(f"{field} entries must be strings, got {g!r}")
        norm = g.strip().lstrip("/").strip()
        if norm:
            cleaned.add(norm)
    return frozenset(cleaned)


class RagAclIndex:
    """In-cluster per-project document index enforcing source-document ACLs before retrieval."""

    def __init__(self) -> None:
        self._chunks: list[dict] = []

    def ingest_document(
        self,
        *,
        org_id: str,
        project_id: str,
        doc_id: str,
        source_type: str,
        source_uri: str,
        text: str,
        allowed_groups: set[str] | list[str],
    ) -> int:
        """Chunk and index a document carrying mandatory non-empty source ACL groups."""
        for fname, fval in (("org_id", org_id), ("project_id", project_id), ("doc_id", doc_id), ("source_uri", source_uri)):
            if not isinstance(fval, str) or not fval.strip():
                raise RagAclError(f"{fname} must be a non-empty string")
        if source_type not in ALLOWED_SOURCE_TYPES:
            raise RagAclError(f"Unsupported source_type {source_type!r}; choose from {sorted(ALLOWED_SOURCE_TYPES)}")
        groups = _normalize_groups(allowed_groups, "allowed_groups")
        if not groups:
            raise RagAclError("Default-deny ACL violation: every document must declare non-empty allowed_groups")
        if not isinstance(text, str) or not text.strip():
            raise RagAclError("Document text cannot be empty")

        # Replace any previous version of this document cleanly
        self._chunks = [
            c for c in self._chunks
            if not (c["org_id"] == org_id and c["project_id"] == project_id and c["doc_id"] == doc_id)
        ]

        parts = chunk_text(text)
        for idx, part in enumerate(parts):
            self._chunks.append({
                "org_id": org_id,
                "project_id": project_id,
                "doc_id": doc_id,
                "source_type": source_type,
                "source_uri": source_uri,
                "chunk_idx": idx,
                "allowed_groups": groups,
                "content": part,
                "tokens": _tokenize(part),
            })
        return len(parts)

    def query(
        self,
        *,
        org_id: str,
        project_id: str,
        question: str,
        user_groups: set[str] | list[str],
        top_k: int = 3,
    ) -> dict:
        """Retrieve chunks strictly permitted for user_groups in org_id/project_id with citations."""
        if isinstance(top_k, bool) or not isinstance(top_k, int) or top_k < 1:
            raise RagAclError("top_k must be a positive integer")
        ug = _normalize_groups(user_groups, "user_groups")
        if not ug:
            return {"org_id": org_id, "project_id": project_id, "hits": [], "citations": [], "answer": ""}

        q_tokens = _tokenize(question)
        scored: list[tuple[float, dict]] = []
        for ch in self._chunks:
            # Strict tenant + ACL pre-filter BEFORE similarity scoring
            if ch["org_id"] != org_id or ch["project_id"] != project_id:
                continue
            if not (ch["allowed_groups"] & ug):
                continue
            score = _cosine(q_tokens, ch["tokens"])
            if score > 0.0:
                scored.append((score, ch))

        scored.sort(key=lambda pair: (-pair[0], pair[1]["doc_id"], pair[1]["chunk_idx"]))
        top = scored[: max(1, int(top_k))]

        hits = []
        citations = []
        excerpts = []
        for score, ch in top:
            cite = f"{ch['source_uri']}#chunk-{ch['chunk_idx']}"
            hits.append({
                "doc_id": ch["doc_id"],
                "source_type": ch["source_type"],
                "source_uri": ch["source_uri"],
                "chunk_idx": ch["chunk_idx"],
                "score": round(score, 4),
                "content": ch["content"],
                "citation": cite,
            })
            citations.append(cite)
            excerpts.append(f"{ch['content']} [{cite}]")

        return {
            "org_id": org_id,
            "project_id": project_id,
            "hits": hits,
            "citations": citations,
            "answer": " ".join(excerpts),
        }
