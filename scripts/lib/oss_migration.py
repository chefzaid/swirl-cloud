#!/usr/bin/env python3
"""Open-source licence-freedom migration planners and parity checks (TODO §32).

Covers the three data/control-plane migrations eliminating non-OSI or copyleft
licence friction for customer and partner installations:
  1. Confluent cp-kafka -> ASF apache/kafka (Apache-2.0)
  2. HashiCorp Vault 2.x (BUSL-1.1) -> OpenBao (MPL-2.0)
  3. Redis (AGPL-3.0-only) -> Valkey (BSD-3-Clause)
"""

from __future__ import annotations

import re

CONFLUENT_ONLY_PREFIXES = ("CONFLUENT_", "KAFKA_CONFLUENT_")
CONFLUENT_CLASS_TOKEN = "io.confluent."
FORBIDDEN_REDIS_MODULES = ("redisearch", "rejson", "redisjson", "redistimeseries", "redisbloom", "redisgraph")


class OssMigrationError(ValueError):
    """Raised when a migration input violates safety or compatibility constraints."""


def cp_env_key_to_kafka_property(env_key: str) -> str | None:
    """Translate a Confluent `KAFKA_*` env key into an Apache Kafka `server.properties` key.

    Follows Confluent's exact dub/cub convention: strip leading `KAFKA_`,
    replace `___` -> `-`, `__` -> `_`, `_` -> `.`, and lowercase.
    Returns None for non-`KAFKA_*` or Confluent-only telemetry keys.
    """
    k = str(env_key or "").strip()
    if not k.startswith("KAFKA_") or k.startswith(CONFLUENT_ONLY_PREFIXES):
        return None
    body = k[len("KAFKA_"):]
    # Preserve triple/double underscore escapes before mapping single underscore -> dot
    body = body.replace("___", "\x01").replace("__", "\x02").replace("_", ".")
    body = body.replace("\x01", "-").replace("\x02", "_")
    return body.lower()


def translate_cp_kafka_env_to_properties(env_map: dict[str, str]) -> dict:
    """Translate cp-kafka StatefulSet env vars into pure ASF apache/kafka server.properties."""
    props: dict[str, str] = {}
    dropped_confluent: list[str] = []
    for k, v in sorted(env_map.items()):
        val = str(v)
        if k.startswith(CONFLUENT_ONLY_PREFIXES) or CONFLUENT_CLASS_TOKEN in val:
            dropped_confluent.append(k)
            continue
        prop = cp_env_key_to_kafka_property(k)
        if prop is not None:
            props[prop] = val

    required = ("process.roles", "node.id", "log.dirs")
    missing = [r for r in required if r not in props]
    if missing:
        raise OssMigrationError(f"Translated ASF Kafka config missing required properties: {', '.join(missing)}")

    properties_text = "\n".join(f"{k}={v}" for k, v in sorted(props.items())) + "\n"
    return {
        "target_image_family": "docker.io/apache/kafka",
        "target_licence": "Apache-2.0",
        "properties": props,
        "properties_text": properties_text,
        "dynamic_listeners_from_startup": "listeners" not in props,
        "dropped_confluent_keys": dropped_confluent,
        "storage_format_cmd": "/opt/kafka/bin/kafka-storage.sh format",
        "server_start_cmd": "/opt/kafka/bin/kafka-server-start.sh /etc/kafka/server.properties",
    }


def render_asf_kafka_start_script() -> str:
    """Render an ASF apache/kafka KRaft startup script preserving never-reformat storage safety."""
    return (
        "#!/usr/bin/env bash\n"
        "# ASF apache/kafka KRaft startup that never reformats existing storage (TODO §32).\n"
        "set -euo pipefail\n"
        ': "${CLUSTER_ID:?}" "${KAFKA_NODE_ID:?}" "${KAFKA_LOG_DIRS:?}" "${BM_KAFKA_ALLOW_INITIAL_FORMAT:?}"\n'
        'mkdir -p "$KAFKA_LOG_DIRS"\n'
        'if [[ -f "$KAFKA_LOG_DIRS/meta.properties" ]]; then\n'
        '  stored_cluster="$(sed -n \'s/^cluster.id=//p\' "$KAFKA_LOG_DIRS/meta.properties")"\n'
        '  stored_node="$(sed -n \'s/^node.id=//p\' "$KAFKA_LOG_DIRS/meta.properties")"\n'
        '  [[ "$stored_cluster" == "$CLUSTER_ID" && "$stored_node" == "$KAFKA_NODE_ID" ]] || {\n'
        '    printf \'Existing Kafka storage identity differs; refusing startup/reformat\\n\' >&2\n'
        "    exit 1\n"
        "  }\n"
        "else\n"
        '  [[ -z "$(find "$KAFKA_LOG_DIRS" -mindepth 1 -maxdepth 1 -print -quit)" ]] || {\n'
        '    printf \'Kafka data exists without meta.properties; refusing reformat\\n\' >&2\n'
        "    exit 1\n"
        "  }\n"
        '  [[ "$BM_KAFKA_ALLOW_INITIAL_FORMAT" == true ]] || {\n'
        '    printf \'Unformatted Kafka PVC requires explicit initial bootstrap\\n\' >&2\n'
        "    exit 1\n"
        "  }\n"
        '  /opt/kafka/bin/kafka-storage.sh format --cluster-id "$CLUSTER_ID" --config /etc/kafka/server.properties --standalone\n'
        "fi\n"
        "exec /opt/kafka/bin/kafka-server-start.sh /etc/kafka/server.properties\n"
    )


def _find_non_exportable_transit_keys(transit_keys: list) -> list[str]:
    non_exportable: list[str] = []
    for k in transit_keys:
        if not isinstance(k, dict) or not str(k.get("name") or "").strip():
            raise OssMigrationError("Each transit_keys entry must be a mapping with a non-empty name")
        if k.get("exportable") is not True:
            non_exportable.append(str(k["name"]).strip())
    return non_exportable


def plan_vault_to_openbao_migration(inventory: dict) -> dict:
    """Plan and validate HashiCorp Vault 2.x (BUSL-1.1) -> OpenBao (MPL-2.0) migration."""
    if not isinstance(inventory, dict):
        raise OssMigrationError("inventory must be a mapping")
    vault_version = str(inventory.get("vault_version") or "").strip()
    if not vault_version:
        raise OssMigrationError("vault_version is required to determine Raft compatibility")
    major_minor = tuple(int(p) for p in re.findall(r"\d+", vault_version)[:2])
    if len(major_minor) < 2:
        raise OssMigrationError(f"Unparseable vault_version {vault_version!r}; expected MAJOR.MINOR[.PATCH]")
    # OpenBao forked from Vault 1.14.x (MPL-2.0); Vault 1.15+ / 2.x Raft binary format requires logical migration.
    direct_raft_compatible = major_minor < (1, 15)
    strategy = "direct-raft-snapshot" if direct_raft_compatible else "logical-export-import"

    kv_mounts = list(inventory.get("kv_mounts") or [])
    policies = list(inventory.get("policies") or [])
    auth_methods = list(inventory.get("auth_methods") or [])
    audit_devices = list(inventory.get("audit_devices") or [])
    transit_keys = list(inventory.get("transit_keys") or [])
    non_exportable_transit = _find_non_exportable_transit_keys(transit_keys)

    warnings = []
    if not direct_raft_compatible:
        warnings.append(
            f"Vault {vault_version} exceeds OpenBao's 1.14 Raft baseline; migrate logically via KV/policy/auth export-import into a fresh OpenBao Raft cluster"
        )
    if non_exportable_transit:
        warnings.append(
            f"Non-exportable Transit key(s) ({', '.join(non_exportable_transit)}) cannot be exported; coordinate application ciphertext re-encryption or dual-key cutover"
        )

    return {
        "from_licence": "BUSL-1.1",
        "to_licence": "MPL-2.0",
        "vault_version": vault_version,
        "direct_raft_compatible": direct_raft_compatible,
        "strategy": strategy,
        "api_compatible_consumers": [
            "ClusterSecretStore/vault-backend",
            "scripts/configure-vault.sh",
            "swirl-cloud-vault-unseal.timer",
            "scripts/backup-k3s.sh",
        ],
        "migration_steps": [
            "1. Export encrypted KV v2 secrets, ACL policies, Kubernetes/OIDC auth configs, and audit device definitions",
            "2. Stand up OpenBao (MPL-2.0) on a restored rehearsal namespace with identical service name 'vault'",
            "3. Import mounts, policies, auth roles, and KV v2 secrets; verify ExternalSecret sync and OIDC sign-in",
            "4. Verify unseal timer, nightly backup snapshot, and recovery kit restore before production cutover",
        ],
        "counts": {
            "kv_mounts": len(kv_mounts),
            "policies": len(policies),
            "auth_methods": len(auth_methods),
            "audit_devices": len(audit_devices),
            "transit_keys": len(transit_keys),
            "non_exportable_transit": len(non_exportable_transit),
        },
        "warnings": warnings,
    }


def _check_valkey_acl_lines(acl_lines: list[str] | None, blockers: list[str]) -> int:
    checked_acls = 0
    for line in acl_lines or []:
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if not s.startswith("user "):
            blockers.append(f"Unrecognized ACL line: {s!r}")
        checked_acls += 1
    return checked_acls


def verify_redis_to_valkey_parity(command_args: list[str], acl_lines: list[str] | None = None) -> dict:
    """Verify Redis -> Valkey (BSD-3-Clause) wire, command, and ACL drop-in compatibility."""
    if isinstance(command_args, (str, bytes)) or not isinstance(command_args, (list, tuple)):
        raise OssMigrationError("command_args must be a list of command argument strings")
    if acl_lines is not None and (isinstance(acl_lines, (str, bytes)) or not isinstance(acl_lines, (list, tuple))):
        raise OssMigrationError("acl_lines must be a list of ACL rule strings")
    joined = " ".join(command_args).lower()
    blockers = []
    for mod in FORBIDDEN_REDIS_MODULES:
        if mod in joined:
            blockers.append(f"Unsupported proprietary/Redis-Stack module referenced: {mod}")
    if "loadmodule" in joined:
        blockers.append("Custom loadmodule directive requires explicit Valkey ABI verification")

    checked_acls = _check_valkey_acl_lines(acl_lines, blockers)

    return {
        "from_licence": "AGPL-3.0-only",
        "to_licence": "BSD-3-Clause",
        "drop_in_compatible": len(blockers) == 0,
        "checked_acl_rules": checked_acls,
        "blockers": blockers,
        "target_binary": "valkey-server",
    }
