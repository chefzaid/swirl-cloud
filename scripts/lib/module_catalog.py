#!/usr/bin/env python3
"""Unified Platform Capability & Module Catalog schema & lifecycle planner (TODO §40).

Generalizes the platform capability checklist (`docs/development.md`) so every
optional service declares its dependencies, resource sizing, Keycloak SSO,
Vault secret paths, NetworkPolicy, backup/restore verification, Prometheus
alerts, and explicit uninstall data-retention choice (`retain-pvc`,
`snapshot-then-purge`, or `purge-immediately`).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

VALID_RETENTION_POLICIES = ("retain-pvc", "snapshot-then-purge", "purge-immediately")


@dataclass(frozen=True)
class ModuleDescriptor:
    slug: str
    name: str
    category: str
    spdx_licence: str
    namespace: str
    min_ram_mib: int
    min_cpu_millicores: int
    storage_gib: int
    dependencies: tuple[str, ...] = field(default_factory=tuple)
    keycloak_client: str = ""
    vault_secret_path: str = ""
    network_policy: str = ""
    backup_included: bool = True
    restore_test_script: str = ""
    alert_group: str = ""
    osi_approved: bool = True
    managed_saas_allowed: bool = True

    def validate(self) -> None:
        if not self.slug or not self.name:
            raise ValueError("Module slug and name are required")
        if self.min_ram_mib <= 0 or self.min_cpu_millicores <= 0:
            raise ValueError(f"Module {self.slug} must declare positive CPU and RAM sizing")
        if not self.keycloak_client:
            raise ValueError(f"Module {self.slug} must declare a Keycloak SSO client")
        if not self.vault_secret_path:
            raise ValueError(f"Module {self.slug} must declare a Vault secret path")
        if not self.network_policy:
            raise ValueError(f"Module {self.slug} must declare a NetworkPolicy")
        if self.backup_included and not self.restore_test_script:
            raise ValueError(f"Module {self.slug} declares backups without a restore test")
        if not self.alert_group:
            raise ValueError(f"Module {self.slug} must declare a Prometheus alert group")


BUILTIN_MODULES: dict[str, ModuleDescriptor] = {
    "postgresql": ModuleDescriptor(
        slug="postgresql",
        name="PostgreSQL 17",
        category="datastore",
        spdx_licence="PostgreSQL",
        namespace="infra",
        min_ram_mib=512,
        min_cpu_millicores=250,
        storage_gib=20,
        keycloak_client="dbgate",
        vault_secret_path="infra/postgres",
        network_policy="postgres-ingress",
        restore_test_script="scripts/test-backup-restore.sh",
        alert_group="swirl-cloud.datastores",
    ),
    "mariadb": ModuleDescriptor(
        slug="mariadb",
        name="MariaDB 11.8 LTS",
        category="datastore",
        spdx_licence="GPL-2.0-only",
        namespace="infra",
        min_ram_mib=512,
        min_cpu_millicores=250,
        storage_gib=10,
        keycloak_client="dbgate",
        vault_secret_path="infra/mariadb",
        network_policy="mariadb-policy",
        restore_test_script="scripts/test-backup-restore.sh",
        alert_group="swirl-cloud.datastores",
    ),
    "odoo": ModuleDescriptor(
        slug="odoo",
        name="Odoo Community ERP",
        category="business",
        spdx_licence="LGPL-3.0-only",
        namespace="corp",
        min_ram_mib=1024,
        min_cpu_millicores=500,
        storage_gib=10,
        dependencies=("postgresql",),
        keycloak_client="odoo",
        vault_secret_path="infra/odoo",
        network_policy="odoo-policy",
        restore_test_script="scripts/test-backup-restore.sh",
        alert_group="swirl-cloud.corp",
    ),
    "zammad": ModuleDescriptor(
        slug="zammad",
        name="Zammad IT Helpdesk",
        category="business",
        spdx_licence="AGPL-3.0-only",
        namespace="corp",
        min_ram_mib=1536,
        min_cpu_millicores=500,
        storage_gib=10,
        dependencies=("postgresql",),
        keycloak_client="zammad",
        vault_secret_path="infra/zammad",
        network_policy="zammad-policy",
        restore_test_script="scripts/test-backup-restore.sh",
        alert_group="swirl-cloud.corp",
    ),
    "bookstack": ModuleDescriptor(
        slug="bookstack",
        name="BookStack Knowledge Base",
        category="workplace",
        spdx_licence="MIT",
        namespace="corp",
        min_ram_mib=256,
        min_cpu_millicores=100,
        storage_gib=5,
        dependencies=("mariadb",),
        keycloak_client="bookstack",
        vault_secret_path="infra/bookstack",
        network_policy="bookstack-policy",
        restore_test_script="scripts/test-backup-restore.sh",
        alert_group="swirl-cloud.corp",
    ),
    "matomo": ModuleDescriptor(
        slug="matomo",
        name="Matomo Web Analytics (CNIL Exempt)",
        category="analytics",
        spdx_licence="GPL-3.0-or-later",
        namespace="corp",
        min_ram_mib=384,
        min_cpu_millicores=150,
        storage_gib=5,
        dependencies=("mariadb",),
        keycloak_client="matomo",
        vault_secret_path="infra/matomo",
        network_policy="matomo-policy",
        restore_test_script="scripts/test-backup-restore.sh",
        alert_group="swirl-cloud.corp",
    ),
    "documenso": ModuleDescriptor(
        slug="documenso",
        name="Documenso Document Signing (eIDAS SES)",
        category="workplace",
        spdx_licence="AGPL-3.0-only",
        namespace="corp",
        min_ram_mib=512,
        min_cpu_millicores=200,
        storage_gib=5,
        dependencies=("postgresql",),
        keycloak_client="documenso",
        vault_secret_path="infra/documenso",
        network_policy="documenso-policy",
        restore_test_script="scripts/test-backup-restore.sh",
        alert_group="swirl-cloud.corp",
    ),
    "open-webui": ModuleDescriptor(
        slug="open-webui",
        name="Open WebUI Sovereign Assistant",
        category="ai",
        spdx_licence="MIT",
        namespace="corp",
        min_ram_mib=512,
        min_cpu_millicores=250,
        storage_gib=5,
        dependencies=("postgresql",),
        keycloak_client="open-webui",
        vault_secret_path="infra/open-webui",
        network_policy="open-webui-policy",
        restore_test_script="scripts/test-backup-restore.sh",
        alert_group="swirl-cloud.ai",
    ),
}


def plan_module_install(
    module_slug: str,
    *,
    installed: set[str] | None = None,
    available_ram_mib: int = 8192,
    managed_saas: bool = False,
) -> dict[str, Any]:
    """Resolve dependency order, check RAM headroom, and verify §32 SaaS licence policy."""
    if module_slug not in BUILTIN_MODULES:
        raise ValueError(f"Unknown module {module_slug!r}")
    already = set(installed or set())
    order: list[ModuleDescriptor] = []
    seen: set[str] = set()

    def _visit(slug: str) -> None:
        if slug in seen or slug in already:
            return
        desc = BUILTIN_MODULES[slug]
        desc.validate()
        if managed_saas and not desc.managed_saas_allowed:
            raise ValueError(
                f"Module {slug!r} ({desc.spdx_licence}) is prohibited under managed SaaS policy (§32)"
            )
        for dep in desc.dependencies:
            _visit(dep)
        seen.add(slug)
        order.append(desc)

    _visit(module_slug)
    total_ram = sum(m.min_ram_mib for m in order)
    total_cpu = sum(m.min_cpu_millicores for m in order)
    total_storage = sum(m.storage_gib for m in order)
    if total_ram > available_ram_mib:
        raise ValueError(
            f"Insufficient RAM headroom for {module_slug}: requires {total_ram} MiB, "
            f"only {available_ram_mib} MiB available"
        )
    return {
        "target": module_slug,
        "installOrder": [m.slug for m in order],
        "addedResources": {
            "ramMib": total_ram,
            "cpuMillicores": total_cpu,
            "storageGib": total_storage,
        },
        "checklistVerified": True,
    }


def plan_module_uninstall(
    module_slug: str,
    *,
    installed: set[str],
    data_retention: str,
    confirm_slug: str = "",
) -> dict[str, Any]:
    """Plan safe module removal with explicit dependency check & data-retention choice."""
    if module_slug not in BUILTIN_MODULES:
        raise ValueError(f"Unknown module {module_slug!r}")
    if data_retention not in VALID_RETENTION_POLICIES:
        raise ValueError(
            f"Explicit data_retention choice required ({VALID_RETENTION_POLICIES}), got {data_retention!r}"
        )
    dependents = sorted(
        slug
        for slug in installed
        if slug != module_slug and slug in BUILTIN_MODULES and module_slug in BUILTIN_MODULES[slug].dependencies
    )
    if dependents:
        raise ValueError(
            f"Cannot uninstall {module_slug!r} while dependent modules remain installed: {dependents}"
        )
    if data_retention == "purge-immediately" and confirm_slug != module_slug:
        raise ValueError(
            f"data_retention='purge-immediately' requires confirm_slug={module_slug!r}"
        )

    steps = [f"scale-down-workloads:{module_slug}", f"remove-ingress-and-sso-client:{module_slug}"]
    if data_retention == "retain-pvc":
        steps.append(f"retain-pvc-and-database:{module_slug}")
    elif data_retention == "snapshot-then-purge":
        steps.extend([f"take-final-snapshot:{module_slug}", f"delete-pvc-and-database:{module_slug}"])
    else:
        steps.append(f"purge-pvc-and-database:{module_slug}")

    return {
        "target": module_slug,
        "dataRetention": data_retention,
        "steps": steps,
    }
