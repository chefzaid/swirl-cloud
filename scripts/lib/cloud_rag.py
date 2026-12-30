#!/usr/bin/env python3
"""Sovereign pgvector-compatible RAG Workbench for Swirl Cloud.

Provides tenant-isolated document ingestion, deterministic chunking, embeddings
via the in-cluster Ollama/vLLM OpenAI-compatible endpoint (with deterministic
hashed-trigram fallback when offline or in unit tests), cosine similarity
retrieval, and grounded answer generation through SovereignAiGateway.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import uuid

import cloud_control_plane as cp

RAG_SCHEMA = """
CREATE TABLE IF NOT EXISTS rag_documents (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    title TEXT NOT NULL,
    source_uri TEXT NOT NULL DEFAULT '',
    content_sha256 TEXT NOT NULL,
    chunk_count INTEGER NOT NULL DEFAULT 0,
    embedding_model TEXT NOT NULL DEFAULT 'local-trigram-v1',
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_rag_docs_proj ON rag_documents(org_id, project_id);

CREATE TABLE IF NOT EXISTS rag_chunks (
    id TEXT PRIMARY KEY,
    document_id TEXT NOT NULL,
    org_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    chunk_index INTEGER NOT NULL,
    content TEXT NOT NULL,
    embedding_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_rag_chunks_proj ON rag_chunks(org_id, project_id);
CREATE INDEX IF NOT EXISTS idx_rag_chunks_doc ON rag_chunks(document_id);
"""

_WORD_RE = re.compile(r"[a-z0-9]{2,}")


def ensure_schema(conn) -> None:
    conn.executescript(RAG_SCHEMA)


def chunk_text(text: str, *, chunk_size: int = 500, overlap: int = 80) -> list[str]:
    cleaned = re.sub(r"\s+", " ", (text or "").strip())
    if not cleaned:
        return []
    if chunk_size <= overlap:
        overlap = 0
    chunks: list[str] = []
    start = 0
    while start < len(cleaned):
        end = min(len(cleaned), start + chunk_size)
        chunks.append(cleaned[start:end].strip())
        if end >= len(cleaned):
            break
        start = max(start + 1, end - overlap)
    return [c for c in chunks if c]


def local_embed(text: str, *, dims: int = 64) -> list[float]:
    """Deterministic unit-normalized hashed feature embedding for offline/CPU RAG."""
    vec = [0.0] * dims
    tokens = _WORD_RE.findall((text or "").lower())
    features = list(tokens)
    for tok in tokens:
        if len(tok) >= 3:
            for i in range(len(tok) - 2):
                features.append(tok[i : i + 3])
    if not features:
        return vec
    for feat in features:
        digest = hashlib.sha256(feat.encode("utf-8")).digest()
        idx = int.from_bytes(digest[:4], "big") % dims
        sign = 1.0 if (digest[4] & 1) == 0 else -1.0
        vec[idx] += sign
    norm = math.sqrt(sum(v * v for v in vec)) or 1.0
    return [round(v / norm, 6) for v in vec]


def cosine_similarity(a: list[float], b: list[float]) -> float:
    if not a or not b or len(a) != len(b):
        return 0.0
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na == 0.0 or nb == 0.0:
        return 0.0
    return dot / (na * nb)


def _embed_text(text: str, *, gateway=None, conn=None, org_id: str = "", project_id: str = "", actor: str = "", embedding_model: str = ""):
    if gateway is not None and embedding_model and embedding_model != "local-trigram-v1":
        try:
            resp = gateway.embeddings(
                conn,
                {"model": embedding_model, "input": text},
                org_id=org_id,
                project_id=project_id,
                actor=actor,
            )
            data = resp.get("data") or []
            if data and isinstance(data[0].get("embedding"), list) and data[0]["embedding"]:
                return [float(x) for x in data[0]["embedding"]], embedding_model
        except Exception:
            pass
    return local_embed(text), "local-trigram-v1"


def ingest_document(
    conn,
    *,
    org_id: str,
    project_id: str,
    title: str,
    content: str,
    actor: str,
    source_uri: str = "",
    embedding_model: str = "local-trigram-v1",
    gateway=None,
    chunk_size: int = 500,
    overlap: int = 80,
    now=None,
) -> dict:
    ensure_schema(conn)
    clean_title = (title or "").strip()
    if not clean_title:
        raise ValueError("Document 'title' is required")
    chunks = chunk_text(content, chunk_size=chunk_size, overlap=overlap)
    if not chunks:
        raise ValueError("Document 'content' must not be empty")
    doc_id = f"rag_{uuid.uuid4().hex[:12]}"
    ts = cp.iso(now)
    sha = hashlib.sha256(content.encode("utf-8")).hexdigest()
    used_model = embedding_model or "local-trigram-v1"

    embedded_chunks = []
    for idx, ch in enumerate(chunks):
        vec, used_model = _embed_text(
            ch,
            gateway=gateway,
            conn=conn,
            org_id=org_id,
            project_id=project_id,
            actor=actor,
            embedding_model=used_model,
        )
        embedded_chunks.append((idx, ch, vec))

    with conn:
        conn.execute(
            """INSERT INTO rag_documents
               (id, org_id, project_id, title, source_uri, content_sha256, chunk_count, embedding_model, created_by, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (doc_id, org_id, project_id, clean_title, source_uri.strip(), sha, len(embedded_chunks), used_model, actor, ts),
        )
        for idx, ch, vec in embedded_chunks:
            conn.execute(
                """INSERT INTO rag_chunks
                   (id, document_id, org_id, project_id, chunk_index, content, embedding_json, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (f"chk_{uuid.uuid4().hex[:12]}", doc_id, org_id, project_id, idx, ch, json.dumps(vec), ts),
            )
    return {
        "id": doc_id,
        "org_id": org_id,
        "project_id": project_id,
        "title": clean_title,
        "source_uri": source_uri.strip(),
        "content_sha256": sha,
        "chunk_count": len(embedded_chunks),
        "embedding_model": used_model,
        "created_by": actor,
        "created_at": ts,
    }


def list_documents(conn, *, org_id: str, project_id: str) -> list[dict]:
    ensure_schema(conn)
    rows = conn.execute(
        """SELECT id, org_id, project_id, title, source_uri, content_sha256,
                  chunk_count, embedding_model, created_by, created_at
           FROM rag_documents WHERE org_id=? AND project_id=? ORDER BY created_at DESC""",
        (org_id, project_id),
    ).fetchall()
    return [dict(r) for r in rows]


def delete_document(conn, *, org_id: str, project_id: str, document_id: str) -> bool:
    ensure_schema(conn)
    with conn:
        conn.execute(
            "DELETE FROM rag_chunks WHERE org_id=? AND project_id=? AND document_id=?",
            (org_id, project_id, document_id),
        )
        cur = conn.execute(
            "DELETE FROM rag_documents WHERE org_id=? AND project_id=? AND id=?",
            (org_id, project_id, document_id),
        )
    return cur.rowcount > 0


def _generate_grounded_answer(
    gateway,
    conn,
    *,
    model: str,
    question: str,
    top_matches: list[dict],
    org_id: str,
    project_id: str,
    actor: str,
) -> tuple[str | None, dict | None]:
    context_block = "\n\n".join(
        f"[{i + 1}] {m['title']}: {m['content']}" for i, m in enumerate(top_matches)
    )
    try:
        chat = gateway.chat_completions(
            conn,
            {
                "model": model,
                "messages": [
                    {
                        "role": "system",
                        "content": "Answer strictly using the provided sovereign project documents. Cite [1], [2], etc.",
                    },
                    {
                        "role": "user",
                        "content": f"Context:\n{context_block}\n\nQuestion: {question}",
                    },
                ],
                "temperature": 0.1,
                "max_tokens": 256,
            },
            org_id=org_id,
            project_id=project_id,
            actor=actor,
        )
        choices = chat.get("choices") or []
        answer = (choices[0].get("message") or {}).get("content") if choices else None
        return answer, chat.get("swirl_metering")
    except Exception:
        return None, None


def query_rag(
    conn,
    *,
    org_id: str,
    project_id: str,
    question: str,
    actor: str,
    top_k: int = 3,
    model: str = "",
    gateway=None,
) -> dict:
    ensure_schema(conn)
    q = (question or "").strip()
    if not q:
        raise ValueError("Field 'question' is required")
    k = max(1, min(10, int(top_k)))
    rows = conn.execute(
        """SELECT c.id, c.document_id, c.chunk_index, c.content, c.embedding_json,
                  d.title, d.source_uri, d.embedding_model
           FROM rag_chunks c
           JOIN rag_documents d ON d.id = c.document_id
           WHERE c.org_id=? AND c.project_id=?""",
        (org_id, project_id),
    ).fetchall()
    if not rows:
        return {"question": q, "matches": [], "answer": None, "grounded": False}

    emb_model = rows[0]["embedding_model"]
    q_vec, _ = _embed_text(
        q,
        gateway=gateway,
        conn=conn,
        org_id=org_id,
        project_id=project_id,
        actor=actor,
        embedding_model=emb_model,
    )
    scored = [
        {
            "chunk_id": r["id"],
            "document_id": r["document_id"],
            "title": r["title"],
            "source_uri": r["source_uri"],
            "chunk_index": int(r["chunk_index"]),
            "score": round(cosine_similarity(q_vec, json.loads(r["embedding_json"])), 4),
            "content": r["content"],
        }
        for r in rows
    ]
    scored.sort(key=lambda item: item["score"], reverse=True)
    top_matches = scored[:k]

    answer, metering = (
        _generate_grounded_answer(
            gateway, conn, model=model, question=q, top_matches=top_matches,
            org_id=org_id, project_id=project_id, actor=actor,
        )
        if gateway is not None and model
        else (None, None)
    )

    return {
        "question": q,
        "matches": top_matches,
        "answer": answer,
        "grounded": bool(top_matches),
        "swirl_metering": metering,
    }
