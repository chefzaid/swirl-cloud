#!/usr/bin/env bash
# Pure ASF Apache Kafka KRaft startup for single-node controller and broker pods.
# Renders /etc/kafka/server.properties from KAFKA_* env vars, never reformats
# existing storage, and launches /opt/kafka/bin/kafka-server-start.sh.
set -euo pipefail
# shellcheck source=/dev/null
. /opt/swirl-cloud/kafka-remote-env.sh

: "${CLUSTER_ID:?}" "${KAFKA_PROCESS_ROLES:?}" "${KAFKA_NODE_ID:?}" "${KAFKA_LOG_DIRS:?}"
if [[ "$KAFKA_PROCESS_ROLES" == broker && -z "${KAFKA_LISTENERS:-}" ]]; then
    export KAFKA_LISTENERS=PLAINTEXT://0.0.0.0:9092
fi
configure_remote_kafka
export LOG_DIR="${LOG_DIR:-/var/log/kafka}"
mkdir -p "$LOG_DIR" /etc/kafka "$KAFKA_LOG_DIRS"
render_kafka_properties /etc/kafka/server.properties

if [[ -f "$KAFKA_LOG_DIRS/meta.properties" ]]; then
    stored_cluster="$(sed -n 's/^cluster\.id=//p' "$KAFKA_LOG_DIRS/meta.properties")"
    stored_node="$(sed -n 's/^\(node\|broker\)\.id=//p' "$KAFKA_LOG_DIRS/meta.properties" | head -n 1)"
    [[ "$stored_cluster" == "$CLUSTER_ID" && "$stored_node" == "$KAFKA_NODE_ID" ]] || {
        printf 'Existing Kafka storage identity differs (cluster=%s node=%s); refusing startup/reformat\n' "$stored_cluster" "$stored_node" >&2
        exit 1
    }
else
    [[ -z "$(find "$KAFKA_LOG_DIRS" -mindepth 1 -maxdepth 1 -print -quit)" ]] || {
        printf 'Kafka data exists without meta.properties; restore metadata before startup\n' >&2
        exit 1
    }
    /opt/kafka/bin/kafka-storage.sh format --cluster-id "$CLUSTER_ID" --config /etc/kafka/server.properties --ignore-formatted
fi

exec /opt/kafka/bin/kafka-server-start.sh /etc/kafka/server.properties
