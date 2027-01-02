#!/usr/bin/env python3
"""Unified Platform Capability & Module Catalog schema, lifecycle planner, and repo auditor (TODO §40).

Generalizes the platform capability checklist (`docs/development.md`) so every
core and optional service declares its dependencies, resource sizing, Keycloak SSO,
Vault secret paths, NetworkPolicy, backup/restore verification, Prometheus
alerts, Helm template path, `k8s/values.yaml` opt-in toggle, and explicit
uninstall data-retention choice (`retain-pvc`, `snapshot-then-purge`, or
`purge-immediately`).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

VALID_RETENTION_POLICIES = ("retain-pvc", "snapshot-then-purge", "purge-immediately")

# Non-module infrastructure / mode templates under k8s/templates/ that are not
# individual add-on catalog services.
INFRASTRUCTURE_MODE_TEMPLATES: frozenset[str] = frozenset(
    {
        "acme-certificates.yaml",
        "application-data.yaml",
        "cloud-control-plane.yaml",
        "gateway-api.yaml",
        "high-availability.yaml",
        "infra-ingress.yaml",
        "kafka-ha.yaml",
        "node-fencing.yaml",
        "postgres-ha.yaml",
        "registry-pull-through.yaml",
        "resources.yaml",
        "untrusted-runtime.yaml",
        "volume-snapshot-class.yaml",
    }
)

IMAGE_DIGEST_RE = re.compile(
    r"([a-z0-9.-]+/[a-z0-9./_-]+):[^\s\"']+@sha256:([0-9a-f]{64})"
)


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
    helm_template: str = ""
    values_toggle: str = ""
    deploys_workload: bool = True

    def validate(self) -> None:
        if not self.slug or not self.name:
            raise ValueError("Module slug and name are required")
        if self.min_ram_mib <= 0 or self.min_cpu_millicores <= 0:
            raise ValueError(f"Module {self.slug} must declare positive CPU and RAM sizing")
        for attr, label in (
            ("keycloak_client", "a Keycloak SSO client"),
            ("vault_secret_path", "a Vault secret path"),
            ("network_policy", "a NetworkPolicy"),
            ("alert_group", "a Prometheus alert group"),
        ):
            if not getattr(self, attr):
                raise ValueError(f"Module {self.slug} must declare {label}")
        if self.backup_included and not self.restore_test_script:
            raise ValueError(f"Module {self.slug} declares backups without a restore test")
        if bool(self.helm_template) != bool(self.values_toggle):
            raise ValueError(
                f"Module {self.slug} must set both helm_template and values_toggle together"
            )


BUILTIN_MODULES: dict[str, ModuleDescriptor] = {
    # ------------------------------------------------------------------
    # Core built-in modules
    # ------------------------------------------------------------------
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
    # ------------------------------------------------------------------
    # Opt-in Helm template modules (all 29 k8s/templates/<module>.yaml)
    # ------------------------------------------------------------------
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
        helm_template="mariadb.yaml",
        values_toggle="mariadb.enabled",
    ),
    "valkey": ModuleDescriptor(
        slug="valkey",
        name="Valkey Cache & Broker",
        category="datastore",
        spdx_licence="BSD-3-Clause",
        namespace="infra",
        min_ram_mib=256,
        min_cpu_millicores=100,
        storage_gib=2,
        keycloak_client="swirl-portal",
        vault_secret_path="infra/valkey",
        network_policy="valkey-policy",
        restore_test_script="scripts/test-backup-restore.sh",
        alert_group="swirl-cloud.datastores",
        helm_template="valkey.yaml",
        values_toggle="valkey.enabled",
    ),
    "clickhouse": ModuleDescriptor(
        slug="clickhouse",
        name="ClickHouse Columnar Analytics",
        category="datastore",
        spdx_licence="Apache-2.0",
        namespace="infra",
        min_ram_mib=1024,
        min_cpu_millicores=500,
        storage_gib=20,
        keycloak_client="swirl-portal",
        vault_secret_path="infra/clickhouse",
        network_policy="clickhouse-policy",
        restore_test_script="scripts/test-backup-restore.sh",
        alert_group="swirl-cloud.datastores",
        helm_template="clickhouse.yaml",
        values_toggle="clickhouse.enabled",
    ),
    "opensearch": ModuleDescriptor(
        slug="opensearch",
        name="OpenSearch Search & Analytics",
        category="search",
        spdx_licence="Apache-2.0",
        namespace="infra",
        min_ram_mib=1024,
        min_cpu_millicores=500,
        storage_gib=20,
        keycloak_client="swirl-portal",
        vault_secret_path="infra/opensearch",
        network_policy="opensearch-policy",
        restore_test_script="scripts/test-backup-restore.sh",
        alert_group="swirl-cloud.datastores",
        helm_template="opensearch.yaml",
        values_toggle="opensearch.enabled",
    ),
    "qdrant": ModuleDescriptor(
        slug="qdrant",
        name="Qdrant Vector Database",
        category="datastore",
        spdx_licence="Apache-2.0",
        namespace="infra",
        min_ram_mib=256,
        min_cpu_millicores=100,
        storage_gib=10,
        keycloak_client="swirl-portal",
        vault_secret_path="infra/qdrant",
        network_policy="qdrant-policy",
        restore_test_script="scripts/test-backup-restore.sh",
        alert_group="swirl-cloud.datastores",
        helm_template="qdrant.yaml",
        values_toggle="qdrant.enabled",
    ),
    "ferretdb": ModuleDescriptor(
        slug="ferretdb",
        name="FerretDB (Apache-2.0 MongoDB-Compatible Proxy)",
        category="datastore",
        spdx_licence="Apache-2.0",
        namespace="infra",
        min_ram_mib=128,
        min_cpu_millicores=100,
        storage_gib=0,
        dependencies=("postgresql",),
        keycloak_client="swirl-portal",
        vault_secret_path="infra/ferretdb",
        network_policy="ferretdb-policy",
        backup_included=False,
        alert_group="swirl-cloud.datastores",
        helm_template="ferretdb.yaml",
        values_toggle="ferretdb.enabled",
    ),
    "apache-kafka": ModuleDescriptor(
        slug="apache-kafka",
        name="ASF Apache Kafka KRaft",
        category="messaging",
        spdx_licence="Apache-2.0",
        namespace="infra",
        min_ram_mib=1024,
        min_cpu_millicores=500,
        storage_gib=20,
        keycloak_client="swirl-portal",
        vault_secret_path="infra/apache-kafka",
        network_policy="kafka-egress",
        restore_test_script="scripts/test-backup-restore.sh",
        alert_group="swirl-cloud.messaging",
    ),
    "nats": ModuleDescriptor(
        slug="nats",
        name="NATS JetStream Messaging",
        category="messaging",
        spdx_licence="Apache-2.0",
        namespace="infra",
        min_ram_mib=256,
        min_cpu_millicores=100,
        storage_gib=5,
        keycloak_client="swirl-portal",
        vault_secret_path="infra/nats",
        network_policy="nats-policy",
        restore_test_script="scripts/test-backup-restore.sh",
        alert_group="swirl-cloud.messaging",
        helm_template="nats.yaml",
        values_toggle="nats.enabled",
    ),
    "rabbitmq": ModuleDescriptor(
        slug="rabbitmq",
        name="RabbitMQ Message Broker",
        category="messaging",
        spdx_licence="MPL-2.0",
        namespace="infra",
        min_ram_mib=512,
        min_cpu_millicores=250,
        storage_gib=5,
        keycloak_client="swirl-portal",
        vault_secret_path="infra/rabbitmq",
        network_policy="rabbitmq-policy",
        restore_test_script="scripts/test-backup-restore.sh",
        alert_group="swirl-cloud.messaging",
        helm_template="rabbitmq.yaml",
        values_toggle="rabbitmq.enabled",
    ),
    "mosquitto": ModuleDescriptor(
        slug="mosquitto",
        name="Eclipse Mosquitto MQTT Broker",
        category="messaging",
        spdx_licence="EPL-2.0",
        namespace="infra",
        min_ram_mib=128,
        min_cpu_millicores=100,
        storage_gib=2,
        keycloak_client="swirl-portal",
        vault_secret_path="infra/mosquitto",
        network_policy="mosquitto-policy",
        restore_test_script="scripts/test-backup-restore.sh",
        alert_group="swirl-cloud.messaging",
        helm_template="mosquitto.yaml",
        values_toggle="iot.mosquitto.enabled",
    ),
    "garage": ModuleDescriptor(
        slug="garage",
        name="Garage Sovereign S3 Storage",
        category="storage",
        spdx_licence="AGPL-3.0-only",
        namespace="infra",
        min_ram_mib=256,
        min_cpu_millicores=150,
        storage_gib=50,
        keycloak_client="swirl-portal",
        vault_secret_path="infra/garage",
        network_policy="garage-policy",
        restore_test_script="scripts/test-backup-restore.sh",
        alert_group="swirl-cloud.storage",
        helm_template="garage.yaml",
        values_toggle="objectStorage.garage.enabled",
    ),
    "seaweedfs": ModuleDescriptor(
        slug="seaweedfs",
        name="SeaweedFS Apache-2.0 S3 Storage",
        category="storage",
        spdx_licence="Apache-2.0",
        namespace="infra",
        min_ram_mib=256,
        min_cpu_millicores=150,
        storage_gib=40,
        keycloak_client="swirl-portal",
        vault_secret_path="infra/seaweedfs",
        network_policy="seaweedfs-policy",
        restore_test_script="scripts/test-backup-restore.sh",
        alert_group="swirl-cloud.storage",
        helm_template="seaweedfs.yaml",
        values_toggle="objectStorage.seaweedfs.enabled",
    ),
    "cosi-garage": ModuleDescriptor(
        slug="cosi-garage",
        name="Kubernetes COSI Garage S3 Provisioner",
        category="storage",
        spdx_licence="Python-2.0",
        namespace="infra",
        min_ram_mib=64,
        min_cpu_millicores=50,
        storage_gib=0,
        keycloak_client="swirl-portal",
        vault_secret_path="infra/garage",
        network_policy="cosi-garage-provisioner-policy",
        restore_test_script="scripts/test-backup-restore.sh",
        alert_group="swirl-cloud.storage",
        helm_template="cosi-garage.yaml",
        values_toggle="objectStorage.garage.enabled",
    ),
    "runner-broker": ModuleDescriptor(
        slug="runner-broker",
        name="Ephemeral GitHub Actions KubeVirt Runner Broker & actions/cache v2",
        category="ci-cd",
        spdx_licence="Python-2.0",
        namespace="infra",
        min_ram_mib=128,
        min_cpu_millicores=50,
        storage_gib=20,
        keycloak_client="swirl-portal",
        vault_secret_path="infra/runner-broker",
        network_policy="runner-broker-policy",
        backup_included=False,
        alert_group="swirl-cloud.control-plane",
        helm_template="runner-broker.yaml",
        values_toggle="runnerBroker.enabled",
    ),
    "openbao": ModuleDescriptor(
        slug="openbao",
        name="OpenBao Secrets Management",
        category="security",
        spdx_licence="MPL-2.0",
        namespace="infra",
        min_ram_mib=256,
        min_cpu_millicores=150,
        storage_gib=5,
        keycloak_client="swirl-portal",
        vault_secret_path="infra/openbao",
        network_policy="openbao-policy",
        restore_test_script="scripts/test-backup-restore.sh",
        alert_group="swirl-cloud.security",
        helm_template="openbao.yaml",
        values_toggle="openbao.enabled",
    ),
    "victorialogs": ModuleDescriptor(
        slug="victorialogs",
        name="VictoriaLogs Light Log Store",
        category="observability",
        spdx_licence="Apache-2.0",
        namespace="infra",
        min_ram_mib=512,
        min_cpu_millicores=250,
        storage_gib=20,
        keycloak_client="grafana",
        vault_secret_path="infra/victorialogs",
        network_policy="victorialogs-policy",
        restore_test_script="scripts/test-backup-restore.sh",
        alert_group="swirl-cloud.observability",
        helm_template="victorialogs.yaml",
        values_toggle="victoriaLogs.enabled",
    ),
    "ntfy": ModuleDescriptor(
        slug="ntfy",
        name="ntfy Sovereign Push & Approvals",
        category="observability",
        spdx_licence="Apache-2.0",
        namespace="infra",
        min_ram_mib=128,
        min_cpu_millicores=100,
        storage_gib=2,
        keycloak_client="swirl-portal",
        vault_secret_path="infra/ntfy",
        network_policy="ntfy-policy",
        restore_test_script="scripts/test-backup-restore.sh",
        alert_group="swirl-cloud.observability",
        helm_template="ntfy.yaml",
        values_toggle="notifications.ntfy.enabled",
    ),
    "freeradius": ModuleDescriptor(
        slug="freeradius",
        name="FreeRADIUS Equipment 802.1X Auth",
        category="network",
        spdx_licence="GPL-2.0-only",
        namespace="infra",
        min_ram_mib=128,
        min_cpu_millicores=100,
        storage_gib=1,
        keycloak_client="swirl-portal",
        vault_secret_path="infra/freeradius",
        network_policy="freeradius-policy",
        backup_included=False,
        alert_group="swirl-cloud.network",
        helm_template="freeradius.yaml",
        values_toggle="equipmentAuth.freeradius.enabled",
    ),
    "fleet": ModuleDescriptor(
        slug="fleet",
        name="FleetDM Endpoint Posture",
        category="security",
        spdx_licence="MIT",
        namespace="infra",
        min_ram_mib=512,
        min_cpu_millicores=250,
        storage_gib=5,
        dependencies=("mariadb", "valkey"),
        keycloak_client="fleet",
        vault_secret_path="infra/fleet",
        network_policy="fleet-policy",
        restore_test_script="scripts/test-backup-restore.sh",
        alert_group="swirl-cloud.security",
        helm_template="fleet.yaml",
        values_toggle="devicePosture.fleet.enabled",
    ),
    "gophish": ModuleDescriptor(
        slug="gophish",
        name="GoPhish Phishing Awareness",
        category="security",
        spdx_licence="MIT",
        namespace="infra",
        min_ram_mib=128,
        min_cpu_millicores=100,
        storage_gib=2,
        keycloak_client="gophish",
        vault_secret_path="infra/gophish",
        network_policy="gophish-policy",
        restore_test_script="scripts/test-backup-restore.sh",
        alert_group="swirl-cloud.security",
        helm_template="gophish.yaml",
        values_toggle="securityAwareness.gophish.enabled",
    ),
    "kopia-server": ModuleDescriptor(
        slug="kopia-server",
        name="Kopia Staff Device Backup",
        category="it-ops",
        spdx_licence="Apache-2.0",
        namespace="infra",
        min_ram_mib=256,
        min_cpu_millicores=150,
        storage_gib=50,
        keycloak_client="kopia",
        vault_secret_path="infra/kopia",
        network_policy="kopia-server-policy",
        restore_test_script="scripts/test-backup-restore.sh",
        alert_group="swirl-cloud.backups",
        helm_template="kopia-server.yaml",
        values_toggle="staffBackup.enabled",
    ),
    "gitlab-pages": ModuleDescriptor(
        slug="gitlab-pages",
        name="GitLab Pages Static Sites",
        category="devops",
        spdx_licence="MIT",
        namespace="infra",
        min_ram_mib=128,
        min_cpu_millicores=100,
        storage_gib=5,
        keycloak_client="gitlab",
        vault_secret_path="infra/gitlab",
        network_policy="gitlab-ingress",
        restore_test_script="scripts/test-backup-restore.sh",
        alert_group="swirl-cloud.devops",
        helm_template="gitlab-pages.yaml",
        values_toggle="gitlabPages.enabled",
        deploys_workload=False,
    ),
    "unleash": ModuleDescriptor(
        slug="unleash",
        name="Unleash Feature Flags",
        category="devops",
        spdx_licence="Apache-2.0",
        namespace="infra",
        min_ram_mib=256,
        min_cpu_millicores=150,
        storage_gib=2,
        dependencies=("postgresql",),
        keycloak_client="unleash",
        vault_secret_path="infra/unleash",
        network_policy="unleash-policy",
        restore_test_script="scripts/test-backup-restore.sh",
        alert_group="swirl-cloud.devops",
        helm_template="unleash.yaml",
        values_toggle="featureFlags.enabled",
    ),
    "keda": ModuleDescriptor(
        slug="keda",
        name="KEDA Event-Driven Autoscaler",
        category="devops",
        spdx_licence="Apache-2.0",
        namespace="infra",
        min_ram_mib=256,
        min_cpu_millicores=200,
        storage_gib=1,
        keycloak_client="swirl-portal",
        vault_secret_path="infra/keda",
        network_policy="keda-policy",
        backup_included=False,
        alert_group="swirl-cloud.devops",
        helm_template="keda.yaml",
        values_toggle="autoscaling.keda.enabled",
    ),
    "pulp": ModuleDescriptor(
        slug="pulp",
        name="Pulp 3 Build Package Proxy",
        category="devops",
        spdx_licence="GPL-2.0-or-later",
        namespace="infra",
        min_ram_mib=512,
        min_cpu_millicores=250,
        storage_gib=20,
        dependencies=("postgresql", "valkey"),
        keycloak_client="swirl-portal",
        vault_secret_path="infra/pulp",
        network_policy="pulp-policy",
        restore_test_script="scripts/test-backup-restore.sh",
        alert_group="swirl-cloud.devops",
        helm_template="pulp.yaml",
        values_toggle="packageProxy.pulp.enabled",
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
        vault_secret_path="corp/bookstack",
        network_policy="bookstack-policy",
        restore_test_script="scripts/test-backup-restore.sh",
        alert_group="swirl-cloud.corp",
        helm_template="bookstack.yaml",
        values_toggle="bookstack.enabled",
    ),
    "nextcloud": ModuleDescriptor(
        slug="nextcloud",
        name="Nextcloud Files & Collaboration",
        category="workplace",
        spdx_licence="AGPL-3.0-or-later",
        namespace="corp",
        min_ram_mib=512,
        min_cpu_millicores=250,
        storage_gib=50,
        dependencies=("postgresql", "valkey"),
        keycloak_client="nextcloud",
        vault_secret_path="corp/nextcloud",
        network_policy="nextcloud-policy",
        restore_test_script="scripts/test-backup-restore.sh",
        alert_group="swirl-cloud.corp",
        helm_template="nextcloud.yaml",
        values_toggle="files.nextcloud.enabled",
    ),
    "collabora": ModuleDescriptor(
        slug="collabora",
        name="Collabora Online CODE Office Suite",
        category="workplace",
        spdx_licence="MPL-2.0",
        namespace="corp",
        min_ram_mib=512,
        min_cpu_millicores=250,
        storage_gib=1,
        dependencies=("nextcloud",),
        keycloak_client="nextcloud",
        vault_secret_path="corp/collabora",
        network_policy="collabora-policy",
        backup_included=False,
        alert_group="swirl-cloud.corp",
        helm_template="collabora.yaml",
        values_toggle="office.collabora.enabled",
    ),
    "paperless-ngx": ModuleDescriptor(
        slug="paperless-ngx",
        name="Paperless-ngx Document Capture",
        category="workplace",
        spdx_licence="GPL-3.0-only",
        namespace="corp",
        min_ram_mib=512,
        min_cpu_millicores=250,
        storage_gib=20,
        dependencies=("postgresql", "valkey"),
        keycloak_client="paperless-ngx",
        vault_secret_path="corp/paperless",
        network_policy="paperless-ngx-policy",
        restore_test_script="scripts/test-backup-restore.sh",
        alert_group="swirl-cloud.corp",
        helm_template="paperless-ngx.yaml",
        values_toggle="paperless.enabled",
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
        vault_secret_path="corp/documenso",
        network_policy="documenso-policy",
        restore_test_script="scripts/test-backup-restore.sh",
        alert_group="swirl-cloud.corp",
        helm_template="documenso.yaml",
        values_toggle="signing.enabled",
    ),
    "grist": ModuleDescriptor(
        slug="grist",
        name="Grist Collaborative Spreadsheets",
        category="workplace",
        spdx_licence="Apache-2.0",
        namespace="corp",
        min_ram_mib=512,
        min_cpu_millicores=250,
        storage_gib=10,
        keycloak_client="grist",
        vault_secret_path="corp/grist",
        network_policy="grist-policy",
        restore_test_script="scripts/test-backup-restore.sh",
        alert_group="swirl-cloud.corp",
        helm_template="grist.yaml",
        values_toggle="grist.enabled",
    ),
    "nocodb": ModuleDescriptor(
        slug="nocodb",
        name="NocoDB Internal Tools & Tables",
        category="workplace",
        spdx_licence="AGPL-3.0-only",
        namespace="corp",
        min_ram_mib=384,
        min_cpu_millicores=200,
        storage_gib=5,
        dependencies=("postgresql",),
        keycloak_client="nocodb",
        vault_secret_path="corp/nocodb",
        network_policy="nocodb-policy",
        restore_test_script="scripts/test-backup-restore.sh",
        alert_group="swirl-cloud.corp",
        helm_template="nocodb.yaml",
        values_toggle="internalTools.nocodb.enabled",
    ),
    "mattermost": ModuleDescriptor(
        slug="mattermost",
        name="Mattermost Team Chat & Ops",
        category="workplace",
        spdx_licence="MIT",
        namespace="infra",
        min_ram_mib=512,
        min_cpu_millicores=250,
        storage_gib=10,
        dependencies=("postgresql",),
        keycloak_client="mattermost",
        vault_secret_path="infra/mattermost",
        network_policy="mattermost-policy",
        restore_test_script="scripts/test-backup-restore.sh",
        alert_group="swirl-cloud.corp",
        helm_template="mattermost.yaml",
        values_toggle="chat.mattermost.enabled",
    ),
    "meshcentral": ModuleDescriptor(
        slug="meshcentral",
        name="MeshCentral Remote Assistance",
        category="it-ops",
        spdx_licence="Apache-2.0",
        namespace="corp",
        min_ram_mib=256,
        min_cpu_millicores=150,
        storage_gib=5,
        keycloak_client="meshcentral",
        vault_secret_path="corp/meshcentral",
        network_policy="meshcentral-policy",
        restore_test_script="scripts/test-backup-restore.sh",
        alert_group="swirl-cloud.corp",
        helm_template="meshcentral.yaml",
        values_toggle="remoteAssistance.meshcentral.enabled",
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
        vault_secret_path="corp/matomo",
        network_policy="matomo-policy",
        restore_test_script="scripts/test-backup-restore.sh",
        alert_group="swirl-cloud.corp",
        helm_template="matomo.yaml",
        values_toggle="matomo.enabled",
    ),
    "superset": ModuleDescriptor(
        slug="superset",
        name="Apache Superset BI & Dashboards",
        category="analytics",
        spdx_licence="Apache-2.0",
        namespace="corp",
        min_ram_mib=1024,
        min_cpu_millicores=500,
        storage_gib=5,
        dependencies=("postgresql", "valkey"),
        keycloak_client="superset",
        vault_secret_path="corp/superset",
        network_policy="superset-policy",
        restore_test_script="scripts/test-backup-restore.sh",
        alert_group="swirl-cloud.corp",
        helm_template="superset.yaml",
        values_toggle="bi.enabled",
    ),
    "open-webui": ModuleDescriptor(
        slug="open-webui",
        name="Open WebUI Sovereign Assistant",
        category="ai",
        spdx_licence="Open-WebUI-License",
        namespace="corp",
        min_ram_mib=512,
        min_cpu_millicores=250,
        storage_gib=5,
        dependencies=("postgresql",),
        keycloak_client="open-webui",
        vault_secret_path="corp/open-webui",
        network_policy="open-webui-policy",
        restore_test_script="scripts/test-backup-restore.sh",
        alert_group="swirl-cloud.ai",
        osi_approved=False,
        managed_saas_allowed=True,
        helm_template="open-webui.yaml",
        values_toggle="aiAssistant.openWebUI.enabled",
    ),
    "libretranslate": ModuleDescriptor(
        slug="libretranslate",
        name="LibreTranslate Offline Translation",
        category="ai",
        spdx_licence="AGPL-3.0-only",
        namespace="corp",
        min_ram_mib=512,
        min_cpu_millicores=500,
        storage_gib=5,
        keycloak_client="swirl-portal",
        vault_secret_path="infra/libretranslate",
        network_policy="libretranslate-policy",
        restore_test_script="scripts/test-backup-restore.sh",
        alert_group="swirl-cloud.ai",
        helm_template="libretranslate.yaml",
        values_toggle="translation.libretranslate.enabled",
    ),
    "ollama": ModuleDescriptor(
        slug="ollama",
        name="Ollama Local Model Runtime",
        category="ai",
        spdx_licence="MIT",
        namespace="corp",
        min_ram_mib=1024,
        min_cpu_millicores=500,
        storage_gib=40,
        dependencies=("open-webui",),
        keycloak_client="open-webui",
        vault_secret_path="corp/open-webui",
        network_policy="ollama-policy",
        backup_included=False,
        alert_group="swirl-cloud.ai",
        helm_template="ollama.yaml",
        values_toggle="aiAssistant.ollama.enabled",
    ),
}


def _resolve_dotted(data: dict[str, Any], path: str) -> Any:
    cur: Any = data
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            raise KeyError(path)
        cur = cur[part]
    return cur


_ES_KEY_RE = re.compile(r"key:\s*([A-Za-z0-9_./-]+)")


def _audit_module_es_keys(slug: str, desc: ModuleDescriptor, txt: str) -> list[str]:
    es_keys: set[str] = set()
    for blk in txt.split("\n---"):
        if "kind: ExternalSecret" in blk:
            es_keys.update(_ES_KEY_RE.findall(blk))
    if es_keys and es_keys != {desc.vault_secret_path}:
        return [f"{slug}: vault_secret_path={desc.vault_secret_path!r} != ExternalSecret keys={sorted(es_keys)}"]
    return []


def _audit_module_images_and_secrets(
    slug: str, desc: ModuleDescriptor, txt: str, licence_map: dict[str, tuple[str, str]],
) -> list[str]:
    errors: list[str] = []
    images = sorted({m.group(1) for m in IMAGE_DIGEST_RE.finditer(txt)})
    if not images:
        errors.append(f"{slug}: {desc.helm_template} has no @sha256 digest-pinned image")
    for img in images:
        candidates = (img, img.removeprefix("docker.io/"), img.removeprefix("docker.io/library/"))
        hit = next((licence_map[c] for c in candidates if c in licence_map), None)
        if hit is None:
            errors.append(f"{slug}: image {img!r} missing from config/third-party-licences.yaml")
        else:
            reg_spdx, customer_use = hit
            if customer_use != "allowed":
                errors.append(f"{slug}: image {img!r} has customer_use={customer_use!r}")
            if reg_spdx != desc.spdx_licence:
                errors.append(f"{slug}: spdx mismatch catalog={desc.spdx_licence!r} vs registry={reg_spdx!r}")
    errors.extend(_audit_module_es_keys(slug, desc, txt))
    return errors


def _audit_workload_markers(
    slug: str, desc: ModuleDescriptor, txt: str, *, pod_sc_partial_ok: bool, ctr_sc_partial_ok: bool,
) -> list[str]:
    errors: list[str] = []
    for marker in (
        "hostUsers: false",
        "runAsNonRoot: true",
        "allowPrivilegeEscalation: false",
        "kind: NetworkPolicy",
    ):
        if marker == "runAsNonRoot: true" and pod_sc_partial_ok and 'include "swirl-cloud.restricted-pod-security-context"' in txt:
            continue
        if marker == "allowPrivilegeEscalation: false" and ctr_sc_partial_ok and 'include "swirl-cloud.restricted-container-security-context"' in txt:
            continue
        if marker not in txt:
            errors.append(f"{slug}: {desc.helm_template} missing {marker!r}")
    return errors


def _audit_module_template(
    repo_root: Path,
    slug: str,
    desc: ModuleDescriptor,
    values: dict[str, Any],
    licence_map: dict[str, tuple[str, str]],
    *,
    pod_sc_partial_ok: bool,
    ctr_sc_partial_ok: bool,
) -> tuple[list[str], bool]:
    errors: list[str] = []
    tpl_path = repo_root / "k8s" / "templates" / desc.helm_template
    if not tpl_path.is_file():
        return [f"{slug}: missing template {desc.helm_template}"], False

    try:
        toggle_val = _resolve_dotted(values, desc.values_toggle)
    except KeyError:
        errors.append(f"{slug}: missing k8s/values.yaml toggle {desc.values_toggle!r}")
    else:
        if toggle_val is not False:
            errors.append(f"{slug}: toggle {desc.values_toggle!r} must default to false, got {toggle_val!r}")

    if desc.deploys_workload:
        txt = tpl_path.read_text(encoding="utf-8")
        errors.extend(_audit_workload_markers(
            slug, desc, txt, pod_sc_partial_ok=pod_sc_partial_ok, ctr_sc_partial_ok=ctr_sc_partial_ok,
        ))
        errors.extend(_audit_module_images_and_secrets(slug, desc, txt, licence_map))
    return errors, True


def audit_catalog_against_repo(repo_root: Path) -> dict[str, Any]:
    """Cross-verify all opt-in Helm templates, values.yaml toggles, PSS rules, and licences."""
    values = yaml.safe_load((repo_root / "k8s" / "values.yaml").read_text(encoding="utf-8"))
    licences_raw = yaml.safe_load(
        (repo_root / "config" / "third-party-licences.yaml").read_text(encoding="utf-8")
    )
    licence_map: dict[str, tuple[str, str]] = {
        comp["name"]: (comp["licence"], comp.get("customer_use", "allowed"))
        for comp in licences_raw.get("components", [])
    }

    errors: list[str] = []
    verified_templates: list[str] = []
    cataloged_templates: set[str] = set()
    workloads_tpl_path = repo_root / "k8s" / "templates" / "_workloads.tpl"
    workloads_tpl_txt = workloads_tpl_path.read_text(encoding="utf-8") if workloads_tpl_path.is_file() else ""
    pod_sc_partial_ok = (
        'define "swirl-cloud.restricted-pod-security-context"' in workloads_tpl_txt
        and "runAsNonRoot: true" in workloads_tpl_txt
    )
    ctr_sc_partial_ok = (
        'define "swirl-cloud.restricted-container-security-context"' in workloads_tpl_txt
        and "allowPrivilegeEscalation: false" in workloads_tpl_txt
    )

    for slug, desc in sorted(BUILTIN_MODULES.items()):
        desc.validate()
        for dep in desc.dependencies:
            if dep not in BUILTIN_MODULES:
                errors.append(f"{slug}: unknown dependency {dep!r}")
        if not desc.helm_template:
            continue
        cataloged_templates.add(desc.helm_template)
        tpl_errors, ok = _audit_module_template(
            repo_root, slug, desc, values, licence_map,
            pod_sc_partial_ok=pod_sc_partial_ok, ctr_sc_partial_ok=ctr_sc_partial_ok,
        )
        errors.extend(tpl_errors)
        if ok:
            verified_templates.append(desc.helm_template)

    # Ensure no opt-in service template exists under k8s/templates/ without a catalog entry.
    on_disk = {
        p.name
        for p in (repo_root / "k8s" / "templates").glob("*.yaml")
        if p.name not in INFRASTRUCTURE_MODE_TEMPLATES
    }
    errors.extend(
        f"uncataloged opt-in Helm template: k8s/templates/{tpl}"
        for tpl in sorted(on_disk - cataloged_templates)
    )

    return {
        "ok": not errors,
        "totalModules": len(BUILTIN_MODULES),
        "optInTemplatesVerified": len(verified_templates),
        "errors": errors,
    }


def catalog_summary() -> dict[str, Any]:
    """Return a structured summary of all built-in and opt-in modules by category."""
    by_category: dict[str, list[str]] = {}
    opt_in = 0
    for slug, desc in sorted(BUILTIN_MODULES.items()):
        by_category.setdefault(desc.category, []).append(slug)
        if desc.helm_template:
            opt_in += 1
    return {
        "totalModules": len(BUILTIN_MODULES),
        "coreModules": len(BUILTIN_MODULES) - opt_in,
        "optInModules": opt_in,
        "categories": by_category,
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
