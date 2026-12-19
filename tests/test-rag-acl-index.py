#!/usr/bin/env python3
"""Tests for access-controlled RAG Documents-as-a-Service index and pgvector schema (TODO §58)."""

from __future__ import annotations

import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts/lib"))

import rag_acl_index as rag  # noqa: E402


class RagAclIndexTests(unittest.TestCase):
    def test_acl_isolation_and_mandatory_citations(self) -> None:
        idx = rag.RagAclIndex()
        idx.ingest_document(
            org_id="acme", project_id="kb", doc_id="eng-runbook",
            source_type="gitlab-wiki", source_uri="gitlab://acme/kb/wiki/postgres-pitr",
            text="PostgreSQL PITR restores WAL segments from S3 backup buckets within five minutes.",
            allowed_groups={"engineering", "platform-admins"},
        )
        idx.ingest_document(
            org_id="acme", project_id="kb", doc_id="hr-payroll-2026",
            source_type="odoo", source_uri="odoo://acme/hr/payroll-confidential-2026",
            text="Confidential payroll bonus pool for executive committee is EUR 450000 in Q4.",
            allowed_groups={"hr-executives"},
        )
        idx.ingest_document(
            org_id="beta", project_id="kb", doc_id="beta-secret",
            source_type="bucket", source_uri="s3://beta-kb/secret.txt",
            text="PostgreSQL PITR secret key for Beta Corp is BETA-ONLY-999.",
            allowed_groups={"engineering"},
        )

        # Engineering user in acme sees eng-runbook with citation, NEVER hr-payroll or beta-secret
        res_eng = idx.query(
            org_id="acme", project_id="kb",
            question="How does PostgreSQL PITR backup restore work?",
            user_groups={"engineering"},
        )
        self.assertEqual(len(res_eng["hits"]), 1)
        self.assertEqual(res_eng["hits"][0]["doc_id"], "eng-runbook")
        self.assertIn("gitlab://acme/kb/wiki/postgres-pitr#chunk-0", res_eng["citations"])
        self.assertNotIn("BETA-ONLY-999", res_eng["answer"])

        # Same engineering user asking directly about payroll receives ZERO text or citations
        res_leak = idx.query(
            org_id="acme", project_id="kb",
            question="What is the confidential payroll bonus pool?",
            user_groups={"engineering"},
        )
        self.assertEqual(res_leak["hits"], [])
        self.assertEqual(res_leak["answer"], "")

        # HR executive DOES retrieve payroll document with source citation
        res_hr = idx.query(
            org_id="acme", project_id="kb",
            question="What is the confidential payroll bonus pool?",
            user_groups={"hr-executives"},
        )
        self.assertEqual(len(res_hr["hits"]), 1)
        self.assertIn("EUR 450000", res_hr["answer"])
        self.assertIn("odoo://acme/hr/payroll-confidential-2026#chunk-0", res_hr["citations"])

    def test_empty_acl_refused_and_pgvector_ddl_valid(self) -> None:
        idx = rag.RagAclIndex()
        with self.assertRaises(rag.RagAclError):
            idx.ingest_document(
                org_id="acme", project_id="kb", doc_id="unprotected",
                source_type="bucket", source_uri="s3://acme/x.txt",
                text="hello world", allowed_groups=[],
            )
        # Bare string or slash-only ACL group must be refused (prevents char-by-char or empty-group bypass)
        with self.assertRaises(rag.RagAclError):
            idx.ingest_document(
                org_id="acme", project_id="kb", doc_id="str-acl",
                source_type="bucket", source_uri="s3://acme/x.txt",
                text="hello world", allowed_groups="hr-executives",
            )
        with self.assertRaises(rag.RagAclError):
            idx.ingest_document(
                org_id="acme", project_id="kb", doc_id="slash-acl",
                source_type="bucket", source_uri="s3://acme/x.txt",
                text="hello world", allowed_groups=["/"],
            )
        with self.assertRaises(rag.RagAclError):
            idx.query(org_id="acme", project_id="kb", question="hello", user_groups="engineering")
        self.assertIn("CREATE EXTENSION IF NOT EXISTS vector;", rag.PGVECTOR_SCHEMA_SQL)
        self.assertIn("USING GIN (allowed_groups)", rag.PGVECTOR_SCHEMA_SQL)
        self.assertIn("vector_cosine_ops", rag.PGVECTOR_SCHEMA_SQL)


if __name__ == "__main__":
    unittest.main()
