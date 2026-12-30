#!/usr/bin/env python3
"""Tests for Sovereign OpenAI-compatible AI Inference Gateway (Phase 0.5)."""

import http.server
import importlib.util
import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts" / "lib"))

import cloud_ai_gateway as aigw
import cloud_control_plane as cp


def _load_gw_server():
    spec = importlib.util.spec_from_file_location("cloud_ai_gateway_srv", ROOT / "scripts" / "cloud-ai-gateway.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class _MockOllamaHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, _fmt, *_args):
        return

    def do_GET(self):  # noqa: N802
        if self.path == "/v1/models":
            body = json.dumps({"object": "list", "data": [{"id": "mistral-small-3.1-24b", "owned_by": "ollama"}]}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    def do_POST(self):  # noqa: N802
        n = int(self.headers.get("Content-Length", "0") or 0)
        req = json.loads(self.rfile.read(n).decode())
        if self.path == "/v1/chat/completions":
            resp = {
                "id": "chatcmpl-test-1",
                "object": "chat.completion",
                "model": req["model"],
                "choices": [{"index": 0, "message": {"role": "assistant", "content": "Bonjour from Swirl Cloud EU"}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 120, "completion_tokens": 45, "total_tokens": 165},
            }
        else:
            resp = {
                "object": "list",
                "data": [{"object": "embedding", "index": 0, "embedding": [0.1, 0.2, 0.3]}],
                "model": req["model"],
                "usage": {"prompt_tokens": 15, "total_tokens": 15},
            }
        body = json.dumps(resp).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class TestCloudAiGateway(unittest.TestCase):
    def test_openai_chat_sse_embeddings_policy_and_metering(self):
        srv_mod = _load_gw_server()
        backend = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockOllamaHandler)
        bport = backend.server_address[1]
        bt = threading.Thread(target=backend.serve_forever, daemon=True)
        bt.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                with cp.CloudControlPlane(Path(tmp) / "cp.db") as plane:
                    gw = aigw.SovereignAiGateway(f"http://127.0.0.1:{bport}")
                    keys = {"swirl_gw_demo": {"actor": "dev@acme", "org_id": "acme", "project_id": "ai"}}
                    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), srv_mod.make_ai_gateway_handler(plane, gw, api_keys=keys))
                    port = srv.server_address[1]
                    t = threading.Thread(target=srv.serve_forever, daemon=True)
                    t.start()
                    try:
                        hdrs = {"Authorization": "Bearer swirl_gw_demo", "Content-Type": "application/json"}
                        # 1. List models excludes non-commercial research-eval-7b-nc
                        with urlopen(Request(f"http://127.0.0.1:{port}/v1/models", headers=hdrs), timeout=5) as r:
                            models = json.loads(r.read().decode())
                        ids = [m["id"] for m in models["data"]]
                        self.assertIn("mistral-small-3.1-24b", ids)
                        self.assertNotIn("research-eval-7b-nc", ids)

                        # 2. Non-commercial model blocked with 403
                        req_nc = Request(
                            f"http://127.0.0.1:{port}/v1/chat/completions", method="POST", headers=hdrs,
                            data=json.dumps({"model": "research-eval-7b-nc", "messages": [{"role": "user", "content": "hi"}]}).encode(),
                        )
                        with self.assertRaises(HTTPError) as ctx:
                            urlopen(req_nc, timeout=5)
                        self.assertEqual(ctx.exception.code, 403)
                        ctx.exception.close()

                        # 3. Chat completion JSON + exact EUR metering
                        req_chat = Request(
                            f"http://127.0.0.1:{port}/v1/chat/completions", method="POST", headers=hdrs,
                            data=json.dumps({"model": "mistral-small-3.1-24b", "messages": [{"role": "user", "content": "hello"}]}).encode(),
                        )
                        with urlopen(req_chat, timeout=5) as r:
                            chat = json.loads(r.read().decode())
                        self.assertIn("Bonjour", chat["choices"][0]["message"]["content"])
                        self.assertGreater(chat["swirl_metering"]["cost_eur"], 0.0)

                        # 4. Streaming SSE chat completion
                        req_sse = Request(
                            f"http://127.0.0.1:{port}/v1/chat/completions", method="POST", headers=hdrs,
                            data=json.dumps({"model": "mistral-small-3.1-24b", "stream": True, "messages": [{"role": "user", "content": "stream"}]}).encode(),
                        )
                        with urlopen(req_sse, timeout=5) as r:
                            sse_text = r.read().decode()
                        self.assertIn("data: [DONE]", sse_text)

                        # 5. Embeddings + Usage summary + Prometheus metrics
                        req_emb = Request(
                            f"http://127.0.0.1:{port}/v1/embeddings", method="POST", headers=hdrs,
                            data=json.dumps({"model": "bge-m3-embeddings", "input": "sovereign cloud"}).encode(),
                        )
                        with urlopen(req_emb, timeout=5) as r:
                            emb = json.loads(r.read().decode())
                        self.assertEqual(emb["data"][0]["embedding"], [0.1, 0.2, 0.3])

                        with urlopen(Request(f"http://127.0.0.1:{port}/v1/usage", headers=hdrs), timeout=5) as r:
                            usage = json.loads(r.read().decode())
                        self.assertEqual(usage["total_requests"], 3)
                        self.assertEqual(usage["total_tokens"], 345)

                        with urlopen(f"http://127.0.0.1:{port}/metrics", timeout=5) as r:
                            self.assertEqual(r.headers.get("X-Content-Type-Options"), "nosniff")
                            self.assertEqual(r.headers.get("Cache-Control"), "no-store")
                            prom = r.read().decode()
                        self.assertIn("swirl_ai_gateway_tokens_total 345", prom)

                        # 6. Spoofed X-Auth-Request-User is refused by default; non-object JSON returns 400
                        with self.assertRaises(HTTPError) as ctx_fa:
                            urlopen(Request(f"http://127.0.0.1:{port}/v1/models", headers={"X-Auth-Request-User": "spoof@evil"}), timeout=5)
                        self.assertEqual(ctx_fa.exception.code, 401)
                        ctx_fa.exception.close()

                        with self.assertRaises(HTTPError) as ctx_bad:
                            urlopen(Request(f"http://127.0.0.1:{port}/v1/chat/completions", method="POST", headers=hdrs, data=b"[]"), timeout=5)
                        self.assertEqual(ctx_bad.exception.code, 400)
                        ctx_bad.exception.close()
                    finally:
                        srv.shutdown()
                        srv.server_close()
        finally:
            backend.shutdown()
            backend.server_close()


if __name__ == "__main__":
    unittest.main()
