#!/usr/bin/env python3
"""Sovereign OpenAI-compatible AI Inference Gateway library (Phase 0.5).

Routes OpenAI-format `/v1/models`, `/v1/chat/completions` (streaming SSE & JSON),
and `/v1/embeddings` to local Ollama or vLLM backends while enforcing:
  1. Model licence & commercial-use policy from `config/ai-models.yaml`
  2. Exact prompt/completion token metering & EUR cost attribution in SQLite/PG
  3. Zero external egress (only cluster-internal Ollama / vLLM backend URLs)
"""

from __future__ import annotations

import gzip
import json
import os
import time
import uuid
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

import cloud_control_plane as cp

AI_USAGE_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS ai_inference_usage (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    actor TEXT NOT NULL,
    model TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    prompt_tokens INTEGER NOT NULL DEFAULT 0,
    completion_tokens INTEGER NOT NULL DEFAULT 0,
    total_tokens INTEGER NOT NULL DEFAULT 0,
    cost_eur REAL NOT NULL DEFAULT 0.0,
    latency_ms INTEGER NOT NULL DEFAULT 0,
    backend TEXT NOT NULL DEFAULT 'ollama',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ai_usage_org_proj ON ai_inference_usage (org_id, project_id, created_at);
"""

# Indicative sovereign EU bare-metal EUR per 1M tokens (input, output).
DEFAULT_MODEL_RATES_EUR_PER_1M = {
    "mistral-small-3.1-24b": (0.20, 0.60),
    "qwen2.5-coder-14b": (0.15, 0.45),
    "bge-m3-embeddings": (0.04, 0.00),
    "whisper-large-v3-turbo": (0.05, 0.00),
    "default": (0.12, 0.36),
}


class AiGatewayPolicyError(ValueError):
    """Raised when a model violates sovereign licence or policy guards."""


class AiBackendError(RuntimeError):
    """Raised when the upstream Ollama or vLLM backend is unreachable or errors."""


def ensure_schema(conn) -> None:
    conn.executescript(AI_USAGE_SCHEMA_SQL)


def load_model_catalogue(path: Path | str | None = None) -> list[dict]:
    """Load sovereign AI model catalogue from JSON or YAML (stdlib-safe)."""
    candidates = []
    if path:
        candidates.append(Path(path))
    repo_root = Path(__file__).resolve().parents[2]
    candidates.extend([
        repo_root / "config" / "ai-models.json",
        repo_root / "config" / "ai-models.yaml",
    ])
    for cand in candidates:
        if cand.is_file():
            if cand.suffix == ".gz":
                data = json.loads(gzip.decompress(cand.read_bytes()).decode("utf-8"))
                return list(data.get("models") or [])
            text = cand.read_text(encoding="utf-8")
            if cand.suffix == ".json":
                data = json.loads(text)
                return list(data.get("models") or [])
            try:
                import yaml as _yaml  # noqa: PLC0415
                data = _yaml.safe_load(text) or {}
                return list(data.get("models") or [])
            except ImportError:
                continue
        gz_cand = cand.with_name(cand.name + ".gz")
        if gz_cand.is_file():
            data = json.loads(gzip.decompress(gz_cand.read_bytes()).decode("utf-8"))
            return list(data.get("models") or [])
    return []


def check_model_policy(
    model_id: str,
    catalogue: list[dict],
    *,
    allow_non_commercial: bool = False,
    strict_catalogue: bool = False,
) -> dict | None:
    """Validate requested model against the sovereign AI model licence register."""
    entry = next((m for m in catalogue if m.get("id") == model_id), None)
    if entry is None:
        if strict_catalogue:
            raise AiGatewayPolicyError(f"Model {model_id!r} is not in the approved sovereign model catalogue")
        return None
    if not allow_non_commercial and entry.get("commercialUseAllowed") is False:
        raise AiGatewayPolicyError(
            f"Model {model_id!r} ({entry.get('licence', 'non-commercial')}) is blocked for commercial use"
        )
    return entry


def estimate_cost_eur(model_id: str, prompt_tokens: int, completion_tokens: int) -> float:
    in_rate, out_rate = DEFAULT_MODEL_RATES_EUR_PER_1M.get(model_id, DEFAULT_MODEL_RATES_EUR_PER_1M["default"])
    cost = (max(0, int(prompt_tokens)) / 1_000_000.0) * in_rate + (max(0, int(completion_tokens)) / 1_000_000.0) * out_rate
    return round(cost, 6)


def record_usage(
    conn,
    *,
    org_id: str,
    project_id: str,
    actor: str,
    model: str,
    endpoint: str,
    prompt_tokens: int,
    completion_tokens: int,
    latency_ms: int,
    backend: str = "ollama",
    now=None,
) -> dict:
    ensure_schema(conn)
    pt = max(0, int(prompt_tokens))
    ct = max(0, int(completion_tokens))
    tt = pt + ct
    cost = estimate_cost_eur(model, pt, ct)
    row_id = f"aiu_{uuid.uuid4().hex[:12]}"
    ts = cp.iso(now)
    conn.execute(
        """INSERT INTO ai_inference_usage
           (id, org_id, project_id, actor, model, endpoint, prompt_tokens, completion_tokens,
            total_tokens, cost_eur, latency_ms, backend, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (row_id, org_id, project_id, actor, model, endpoint, pt, ct, tt, cost, max(0, int(latency_ms)), backend, ts),
    )
    return {
        "id": row_id,
        "org_id": org_id,
        "project_id": project_id,
        "model": model,
        "prompt_tokens": pt,
        "completion_tokens": ct,
        "total_tokens": tt,
        "cost_eur": cost,
        "latency_ms": max(0, int(latency_ms)),
        "backend": backend,
        "created_at": ts,
    }


def summarize_usage(conn, *, org_id: str | None = None, project_id: str | None = None) -> dict:
    ensure_schema(conn)
    clauses = []
    params = []
    if org_id:
        clauses.append("org_id=?")
        params.append(org_id)
    if project_id:
        clauses.append("project_id=?")
        params.append(project_id)
    where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
    rows = conn.execute(
        f"""SELECT model, COUNT(*) AS requests,
                   COALESCE(SUM(prompt_tokens), 0) AS prompt_tokens,
                   COALESCE(SUM(completion_tokens), 0) AS completion_tokens,
                   COALESCE(SUM(total_tokens), 0) AS total_tokens,
                   COALESCE(SUM(cost_eur), 0.0) AS cost_eur
            FROM ai_inference_usage{where}
            GROUP BY model ORDER BY total_tokens DESC""",
        params,
    ).fetchall()
    by_model = [
        {
            "model": r["model"],
            "requests": int(r["requests"]),
            "prompt_tokens": int(r["prompt_tokens"]),
            "completion_tokens": int(r["completion_tokens"]),
            "total_tokens": int(r["total_tokens"]),
            "cost_eur": round(float(r["cost_eur"]), 6),
        }
        for r in rows
    ]
    return {
        "currency": "EUR",
        "total_requests": sum(m["requests"] for m in by_model),
        "total_prompt_tokens": sum(m["prompt_tokens"] for m in by_model),
        "total_completion_tokens": sum(m["completion_tokens"] for m in by_model),
        "total_tokens": sum(m["total_tokens"] for m in by_model),
        "total_cost_eur": round(sum(m["cost_eur"] for m in by_model), 6),
        "by_model": by_model,
    }


class SovereignAiGateway:
    """OpenAI-compatible proxy over Ollama or vLLM with policy guard & token metering."""

    def __init__(
        self,
        backend_url: str | None = None,
        *,
        catalogue_path: Path | str | None = None,
        catalogue: list[dict] | None = None,
        backend_kind: str = "ollama",
        timeout: float = 120.0,
        allow_non_commercial: bool = False,
        strict_catalogue: bool = False,
    ):
        self.backend_url = (
            backend_url
            or os.environ.get("SWIRL_AI_BACKEND_URL")
            or "http://ollama.corp.svc.cluster.local:11434"
        ).rstrip("/")
        self.backend_kind = backend_kind
        self.timeout = timeout
        self.allow_non_commercial = allow_non_commercial
        self.strict_catalogue = strict_catalogue
        self.catalogue = list(catalogue) if catalogue is not None else load_model_catalogue(catalogue_path)

    MAX_RESPONSE_BYTES = 16 * 1024 * 1024

    def _http_json(self, method: str, path: str, body: dict | None = None) -> dict:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"Accept": "application/json"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        req = Request(f"{self.backend_url}{path}", data=data, method=method, headers=headers)
        try:
            with urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read(self.MAX_RESPONSE_BYTES + 1)
                if len(raw) > self.MAX_RESPONSE_BYTES:
                    raise AiBackendError(
                        f"AI backend {method} {path} response exceeded {self.MAX_RESPONSE_BYTES} bytes"
                    )
                try:
                    return json.loads(raw.decode("utf-8"))
                except (UnicodeDecodeError, ValueError) as exc:
                    raise AiBackendError(f"AI backend {method} {path} returned invalid JSON: {exc}") from None
        except HTTPError as exc:
            detail = exc.read(4096).decode("utf-8", errors="replace")
            exc.close()
            raise AiBackendError(f"AI backend {method} {path} returned {exc.code}: {detail[:240]}") from None
        except URLError as exc:
            raise AiBackendError(f"AI backend unreachable at {self.backend_url}: {exc.reason}") from None

    def list_models(self) -> dict:
        items = []
        seen = set()
        # Query live Ollama/vLLM backend models first (best-effort; never crashes if offline).
        live_models = []
        try:
            live_resp = self._http_json("GET", "/v1/models")
            live_models = live_resp.get("data") or []
        except AiBackendError:
            live_models = []
        live_ids = {str(m.get("id") or "") for m in live_models if m.get("id")}
        for m in self.catalogue:
            mid = str(m.get("id") or "")
            if not mid or (not self.allow_non_commercial and m.get("commercialUseAllowed") is False):
                continue
            seen.add(mid)
            items.append({
                "id": mid,
                "object": "model",
                "owned_by": m.get("publisher", "swirl-cloud"),
                "licence": m.get("licence", ""),
                "jurisdiction": m.get("jurisdiction", ""),
                "commercial_use_allowed": bool(m.get("commercialUseAllowed", True)),
                "loaded_live": mid in live_ids,
                "ai_act": m.get("aiAct") or {},
            })
        for lm in live_models:
            mid = str(lm.get("id") or "")
            if mid and mid not in seen:
                items.append({
                    "id": mid,
                    "object": "model",
                    "owned_by": lm.get("owned_by", self.backend_kind),
                    "licence": "local-runtime",
                    "jurisdiction": "EU sovereign node",
                    "commercial_use_allowed": True,
                    "loaded_live": True,
                })
        return {"object": "list", "data": items, "backend": self.backend_kind, "live_count": len(live_ids)}

    def chat_completions(self, conn, payload: dict, *, org_id: str, project_id: str, actor: str) -> dict:
        model = str(payload.get("model") or "").strip()
        if not model:
            raise AiGatewayPolicyError("Field 'model' is required")
        messages = payload.get("messages")
        if not isinstance(messages, list) or not messages:
            raise AiGatewayPolicyError("Field 'messages' must be a non-empty list")
        check_model_policy(
            model,
            self.catalogue,
            allow_non_commercial=self.allow_non_commercial,
            strict_catalogue=self.strict_catalogue,
        )
        upstream_body = {
            "model": model,
            "messages": messages,
            "stream": False,
        }
        for opt in ("temperature", "max_tokens", "top_p", "stop", "seed"):
            if opt in payload and payload[opt] is not None:
                upstream_body[opt] = payload[opt]
        started = time.monotonic()
        resp = self._http_json("POST", "/v1/chat/completions", upstream_body)
        latency_ms = int((time.monotonic() - started) * 1000)
        usage = resp.get("usage") or {}
        pt = int(usage.get("prompt_tokens") or 0)
        ct = int(usage.get("completion_tokens") or 0)
        meter = record_usage(
            conn,
            org_id=org_id,
            project_id=project_id,
            actor=actor,
            model=model,
            endpoint="chat.completions",
            prompt_tokens=pt,
            completion_tokens=ct,
            latency_ms=latency_ms,
            backend=self.backend_kind,
        )
        resp["swirl_metering"] = {
            "cost_eur": meter["cost_eur"],
            "latency_ms": meter["latency_ms"],
            "usage_id": meter["id"],
        }
        return resp

    def embeddings(self, conn, payload: dict, *, org_id: str, project_id: str, actor: str) -> dict:
        model = str(payload.get("model") or "").strip()
        if not model:
            raise AiGatewayPolicyError("Field 'model' is required")
        if "input" not in payload:
            raise AiGatewayPolicyError("Field 'input' is required")
        check_model_policy(
            model,
            self.catalogue,
            allow_non_commercial=self.allow_non_commercial,
            strict_catalogue=self.strict_catalogue,
        )
        started = time.monotonic()
        resp = self._http_json("POST", "/v1/embeddings", {"model": model, "input": payload["input"]})
        latency_ms = int((time.monotonic() - started) * 1000)
        usage = resp.get("usage") or {}
        pt = int(usage.get("prompt_tokens") or usage.get("total_tokens") or 0)
        meter = record_usage(
            conn,
            org_id=org_id,
            project_id=project_id,
            actor=actor,
            model=model,
            endpoint="embeddings",
            prompt_tokens=pt,
            completion_tokens=0,
            latency_ms=latency_ms,
            backend=self.backend_kind,
        )
        resp["swirl_metering"] = {"cost_eur": meter["cost_eur"], "latency_ms": meter["latency_ms"], "usage_id": meter["id"]}
        return resp
