#!/usr/bin/env python3
"""Tests for tenant-scoped compliance/exit export and agent tasks (TODO §50, §52)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts" / "lib"))

from agent_tasks import AgentTaskSpec, execute_agent_task  # noqa: E402
from tenant_compliance_export import (  # noqa: E402
    build_tenant_compliance_pack,
    build_tenant_exit_bundle,
)


class TenantExportAndAgentTasksTests(unittest.TestCase):
    def test_canary_a_compliance_pack_excludes_canary_b_and_infra(self) -> None:
        pack = build_tenant_compliance_pack(
            tenant_slug="canary-a",
            period="2026-12",
            audit_events=[
                {"tenant": "canary-a", "namespace": "canary-a-prod", "action": "deploy"},
                {"tenant": "canary-b", "namespace": "canary-b-prod", "action": "deploy"},
                {"tenant": "canary-a", "namespace": "infra", "action": "secret-read"},
                {"tenant": "canary-a", "namespace": " INFRA ", "action": "secret-read-upper"},
                {"tenant": "canary-a", "namespace": "canary-b-prod", "action": "cross-ns"},
                {"tenant": "canary-a", "namespace": "platform-audit", "action": "platform-ns"},
                {"tenant": "canary-a", "org_id": "canary-b", "namespace": "canary-a-prod", "action": "conflicting-org"},
            ],
            access_identities=[
                {"tenant": "canary-a", "identity": "alice@canary-a.eu"},
                {"tenant": "canary-b", "identity": "bob@canary-b.eu"},
            ],
            assets=[{"tenant": "canary-a", "namespace": "canary-a-prod", "kind": "Deployment"}],
            processing_records=[{"tenant": "canary-a", "record": "customer-orders"}],
        )
        self.assertEqual(len(pack["auditEvents"]), 1)
        self.assertEqual(pack["auditEvents"][0]["namespace"], "canary-a-prod")
        self.assertEqual(len(pack["accessIdentities"]), 1)
        self.assertEqual(len(pack["manifestSha256"]), 64)

    def test_tenant_exit_bundle_enforces_namespace_ownership_and_zero_exit_fee(self) -> None:
        with self.assertRaises(ValueError):
            build_tenant_exit_bundle(
                tenant_slug="canary-a",
                namespaces=["canary-a-prod", "canary-b-prod"],
                databases=[],
                volumes=[],
                buckets=[],
                recovery_key_fingerprint="sha256:abcdef0123456789",
                exported_at="2026-12-13T22:00:00Z",
            )
        bundle = build_tenant_exit_bundle(
            tenant_slug="canary-a",
            namespaces=["canary-a-int", "canary-a-prod"],
            databases=[{"name": "canary_a_prod", "sha256": "b" * 64}],
            volumes=[{"pvc": "canary-a-uploads", "snapshotId": "snap-1"}],
            buckets=[{"name": "canary-a-media"}],
            recovery_key_fingerprint="sha256:abcdef0123456789",
            exported_at="2026-12-13T22:00:00Z",
        )
        self.assertEqual(bundle["exitFeeEur"], 0.0)
        self.assertTrue(bundle["dataActCompliant"])
        self.assertEqual(len(bundle["bundleSha256"]), 64)
        with self.assertRaises(ValueError):
            build_tenant_exit_bundle(
                tenant_slug="canary-a",
                namespaces="canary-a-prod",  # type: ignore[arg-type]
                databases=[], volumes=[], buckets=[],
                recovery_key_fingerprint="sha256:abcdef0123456789",
                exported_at="2026-12-13T22:00:00Z",
            )

    def test_agent_task_blocks_direct_prod_changes_and_cloud_llm_leakage(self) -> None:
        spec = AgentTaskSpec(
            task_id="task-001",
            project="shop",
            trigger_type="failed_pipeline",
            trigger_ref="pipeline#42",
            output_mode="merge_request",
            actor_token_name="agent-dep-bot",
            max_budget_eur=0.50,
            ai_model="local/qwen2.5-coder-32b",
            data_classification="confidential",
        )
        res = execute_agent_task(
            spec,
            proposed_actions=["open_merge_request"],
            estimated_cost_eur=0.08,
            summary_markdown="Updated vulnerable dependency in MR !19.",
        )
        self.assertEqual(res["actor"]["type"], "ai-agent")
        self.assertTrue(res["aiActNotice"]["humanReviewRequired"])
        self.assertFalse(res["aiGateway"]["promptLogged"])

        with self.assertRaises(PermissionError):
            execute_agent_task(
                spec,
                proposed_actions=["deploy_prod"],
                estimated_cost_eur=0.05,
                summary_markdown="Attempted prod deploy",
            )

        with self.assertRaises(ValueError):
            AgentTaskSpec(
                task_id="task-002",
                project="shop",
                trigger_type="alert",
                trigger_ref="alert#7",
                output_mode="incident_note",
                actor_token_name="agent-ops",
                ai_model="external/us-llm",
                data_classification="Confidential",
            ).validate()

        # Admin role, NaN budget, negative/NaN cost, and case-variant forbidden action refused
        for bad_spec in (
            AgentTaskSpec(
                task_id="t3", project="shop", trigger_type="alert", trigger_ref="a1",
                output_mode="incident_note", actor_token_name="agent-ops", project_role="Admin",
            ),
            AgentTaskSpec(
                task_id="t4", project="shop", trigger_type="alert", trigger_ref="a1",
                output_mode="incident_note", actor_token_name="agent-ops", max_budget_eur=float("nan"),
            ),
            AgentTaskSpec(
                task_id="t5", project="shop", trigger_type="alert", trigger_ref="a1",
                output_mode="incident_note", actor_token_name="agent-ops", max_budget_eur=True,
            ),
        ):
            with self.assertRaises(ValueError):
                bad_spec.validate()

        with self.assertRaises(PermissionError):
            execute_agent_task(
                spec,
                proposed_actions=[" Deploy_Prod "],
                estimated_cost_eur=0.05,
                summary_markdown="Case-variant prod deploy",
            )
        with self.assertRaises(ValueError):
            execute_agent_task(
                spec,
                proposed_actions=["open_merge_request"],
                estimated_cost_eur=float("nan"),
                summary_markdown="NaN cost",
            )
        # Bare string proposed_actions must be rejected (never iterated char-by-char to bypass FORBIDDEN_ACTIONS)
        with self.assertRaises(ValueError):
            execute_agent_task(
                spec,
                proposed_actions="deploy_prod",
                estimated_cost_eur=0.05,
                summary_markdown="Bare string bypass attempt",
            )


if __name__ == "__main__":
    unittest.main()
