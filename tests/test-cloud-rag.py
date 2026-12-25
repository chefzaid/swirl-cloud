#!/usr/bin/env python3
"""Tests for Sovereign pgvector RAG Workbench (ingest, vector retrieval, grounded answer, delete)."""

import http.server
import importlib.util
import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts" / "lib"))

import cloud_control_plane as cp


def _load_api():
    spec = importlib.util.spec_from_file_location("cloud_api_rag_test", ROOT / "scripts" / "cloud-api.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestSovereignRagWorkbench(unittest.TestCase):
    def test_rag_ingest_query_and_delete(self):
        api = _load_api()
        with tempfile.TemporaryDirectory() as tmp:
            with cp.CloudControlPlane(Path(tmp) / "cp.db") as plane:
                tokens = {"owner": {"actor": "alice", "role": "owner"}}
                srv = http.server.ThreadingHTTPServer(
                    ("127.0.0.1", 0),
                    api.make_handler(plane, tokens, rate_limiter=api.RateLimiter(max_requests=0)),
                )
                port = srv.server_address[1]
                t = threading.Thread(target=srv.serve_forever, daemon=True)
                t.start()
                try:
                    def call(method, path, body=None):
                        req = Request(
                            f"http://127.0.0.1:{port}{path}",
                            method=method,
                            data=json.dumps(body).encode() if body is not None else None,
                            headers={"Authorization": "Bearer owner", "Content-Type": "application/json"},
                        )
                        with urlopen(req, timeout=5) as r:
                            return r.status, json.loads(r.read().decode())

                    st, d1 = call("POST", "/v1/projects/acme/prod/rag/ingest", {
                        "title": "EU Sovereign Storage Policy",
                        "source_uri": "s3://policies/storage.md",
                        "content": "Swirl Cloud runs Garage S3 and SeaweedFS inside European Union bare metal nodes with zero external egress.",
                    })
                    self.assertEqual(st, 201)
                    doc_id = d1["document"]["id"]
                    self.assertGreaterEqual(d1["document"]["chunk_count"], 1)

                    call("POST", "/v1/projects/acme/prod/rag/ingest", {
                        "title": "PostgreSQL PITR Runbook",
                        "content": "CloudNativePG streams WAL archives to Garage S3 for continuous point-in-time recovery and instant fork clones.",
                    })

                    st, listed = call("GET", "/v1/projects/acme/prod/rag/documents")
                    self.assertEqual(st, 200)
                    self.assertEqual(len(listed["items"]), 2)

                    st, q = call("POST", "/v1/projects/acme/prod/rag/query", {
                        "question": "How does CloudNativePG handle point-in-time recovery and WAL archives?",
                        "top_k": 2,
                    })
                    self.assertEqual(st, 200)
                    self.assertTrue(q["grounded"])
                    self.assertEqual(q["matches"][0]["title"], "PostgreSQL PITR Runbook")

                    st, rm = call("DELETE", f"/v1/projects/acme/prod/rag/documents/{doc_id}")
                    self.assertEqual(st, 200)
                    self.assertEqual(rm["deleted"], doc_id)

                    _, listed2 = call("GET", "/v1/projects/acme/prod/rag/documents")
                    self.assertEqual(len(listed2["items"]), 1)
                finally:
                    srv.shutdown()
                    srv.server_close()


if __name__ == "__main__":
    unittest.main()
