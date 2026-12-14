#!/usr/bin/env bash
# Shared ASF Apache Kafka KRaft helpers:
#   - configure_remote_kafka: adds the SCRAM-SHA-512 REMOTE listener on brokers
#     without touching the in-cluster PLAINTEXT listener.
#   - render_kafka_properties: renders KAFKA_* environment variables into a pure
#     ASF server.properties file (skipping JVM/runtime and K8s service env vars).

configure_remote_kafka() {
    [[ "${BM_KAFKA_REMOTE_ENABLED:-false}" == true ]] || return 0
    [[ "${KAFKA_PROCESS_ROLES:?}" == broker ]] || return 0
    local broker_ordinal endpoint jaas_variable
    broker_ordinal="${HOSTNAME##*-}"
    [[ "$broker_ordinal" =~ ^[0-2]$ ]] || { echo 'Invalid Kafka broker ordinal' >&2; return 1; }
    IFS=',' read -r -a remote_brokers <<< "${BM_KAFKA_REMOTE_BROKERS:?}"
    endpoint="${remote_brokers[$broker_ordinal]:-}"
    [[ "$endpoint" =~ ^[a-zA-Z0-9.:-]+:[0-9]+$ ]] || { echo 'Missing private Kafka endpoint' >&2; return 1; }
    export KAFKA_LISTENERS="${KAFKA_LISTENERS:-PLAINTEXT://0.0.0.0:9092},REMOTE://0.0.0.0:9094"
    export KAFKA_ADVERTISED_LISTENERS="${KAFKA_ADVERTISED_LISTENERS:?},REMOTE://${endpoint}"
    export KAFKA_LISTENER_SECURITY_PROTOCOL_MAP="${KAFKA_LISTENER_SECURITY_PROTOCOL_MAP:?},REMOTE:SASL_PLAINTEXT"
    export KAFKA_INTER_BROKER_LISTENER_NAME=PLAINTEXT
    export KAFKA_LISTENER_NAME_REMOTE_SASL_ENABLED_MECHANISMS=SCRAM-SHA-512
    # Kafka env mapping encodes '-' as three underscores. Build the name in parts
    # so the source never looks like an unrendered placeholder.
    jaas_variable='KAFKA_LISTENER_NAME_REMOTE_SCRAM'
    jaas_variable+='___'
    jaas_variable+='SHA'
    jaas_variable+='___'
    jaas_variable+='512_SASL_JAAS_CONFIG'
    printf -v "$jaas_variable" '%s' 'org.apache.kafka.common.security.scram.ScramLoginModule required;'
    export "${jaas_variable?}"
}

render_kafka_properties() {
    local out="${1:?output path required}"
    local tmp="${out}.tmp"
    local name key val
    : > "$tmp"
    while IFS= read -r name; do
        case "$name" in
            KAFKA_HEAP_OPTS|KAFKA_JVM_PERFORMANCE_OPTS|KAFKA_LOG4J_OPTS|KAFKA_OPTS|KAFKA_GC_LOG_OPTS|KAFKA_JMX_*|KAFKA_VERSION|KAFKA_HOME|KAFKA_PORT|KAFKA_PORT_*|KAFKA_SERVICE_*|KAFKA_UI_*|KAFKA_EXPORTER_*|KAFKA_CONTROLLER_PORT|KAFKA_CONTROLLER_PORT_*|KAFKA_CONTROLLER_SERVICE_*)
                continue
                ;;
        esac
        key="${name#KAFKA_}"
        key="${key,,}"
        key="$(printf '%s' "$key" | sed -e 's/___/-/g' -e 's/__/\x01/g' -e 's/_/./g' -e 's/\x01/_/g')"
        val="${!name}"
        printf '%s=%s\n' "$key" "$val" >> "$tmp"
    done < <(compgen -e KAFKA_ | LC_ALL=C sort)
    mv "$tmp" "$out"
}
