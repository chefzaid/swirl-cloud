#!/usr/bin/env bash
# k8s/files/kafka-start.sh, the HA ASF Apache Kafka startup, run with its image
# paths moved under a temporary root and stub kafka-storage.sh / kafka-server-start.sh:
# controllers and brokers get their node IDs and listeners; only empty storage is
# formatted, the first controller standalone and the rest without initial controllers;
# the original volume is formatted only when a fresh bootstrap is allowed; storage
# whose cluster or node/broker ID differs, or data without meta.properties, stops
# the start before anything is written; a combined or unknown role and an unexpected
# ordinal are refused.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fail() { printf '[FAIL] %s\n' "$*" >&2; exit 1; }
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
mkdir -p "$T/opt/kafka/bin" "$T/opt/swirl-cloud" "$T/etc/kafka"
sed -e "s#/opt/kafka/bin/#$T/opt/kafka/bin/#g" \
    -e "s#/opt/swirl-cloud/#$T/opt/swirl-cloud/#g" \
    -e "s#/etc/kafka#$T/etc/kafka#g" \
    "$ROOT/k8s/files/kafka-start.sh" > "$T/kafka-start.sh"
grep -qE '(^|[[:space:]"'\''])(/etc/confluent|/opt/swirl-cloud|/etc/kafka|/opt/kafka/bin)' "$T/kafka-start.sh" && fail 'An image path was not moved under the test root'
cat > "$T/opt/swirl-cloud/kafka-remote-env.sh" <<'STUB'
configure_remote_kafka() { echo "remote-env" >> "$CALLS"; }
render_kafka_properties() { echo "render-props $1" >> "$CALLS"; : > "$1"; }
STUB
cat > "$T/opt/kafka/bin/kafka-server-start.sh" <<'STUB'
#!/usr/bin/env bash
echo "launch node=$KAFKA_NODE_ID listeners=$KAFKA_LISTENERS advertised=$KAFKA_ADVERTISED_LISTENERS voters=${KAFKA_CONTROLLER_QUORUM_VOTERS-unset} cfg=$1" >> "$CALLS"
STUB
cat > "$T/opt/kafka/bin/kafka-storage.sh" <<'STUB'
#!/usr/bin/env bash
echo "kafka-storage $*" >> "$CALLS"
printf 'cluster.id=%s\nnode.id=%s\n' "$CLUSTER_ID" "$KAFKA_NODE_ID" > "$KAFKA_LOG_DIRS/meta.properties"
STUB
chmod +x "$T/opt/kafka/bin"/*

run() {
  local pod="$1" roles="$2" allow="$3"
  : > "$T/calls"
  env CALLS="$T/calls" POD_NAME="$pod" POD_NAMESPACE=infra CLUSTER_ID=MkU3OEVBNTcwNTJENDM2Qk \
    KAFKA_PROCESS_ROLES="$roles" KAFKA_LOG_DIRS="$T/data/$pod" BM_KAFKA_ALLOW_INITIAL_FORMAT="$allow" \
    KAFKA_CONTROLLER_QUORUM_VOTERS=stale bash "$T/kafka-start.sh" > "$T/out" 2>&1
}
meta() { mkdir -p "$T/data/$1"; printf 'cluster.id=%s\nnode.id=%s\n' "$2" "$3" > "$T/data/$1/meta.properties"; }

# Fresh storage: the first controller bootstraps the quorum on its own.
run kafka-controller-0 controller true || fail "The first controller does not start: $(cat "$T/out")"
grep -q -- '^kafka-storage format --cluster-id MkU3OEVBNTcwNTJENDM2Qk --config .*/etc/kafka/server.properties --standalone$' "$T/calls" \
  || fail "The first controller was not formatted standalone: $(cat "$T/calls")"
grep -qx "launch node=3000 listeners=CONTROLLER://0.0.0.0:9093 advertised=CONTROLLER://kafka-controller-0.kafka-controller.infra.svc.cluster.local:9093 voters=unset cfg=$T/etc/kafka/server.properties" "$T/calls" \
  || fail "Unexpected controller launch: $(grep launch "$T/calls")"
grep -q '^remote-env' "$T/calls" || fail 'The remote listener settings were not applied'

# Fresh storage on the other nodes joins without initial controllers, even
# when the fresh bootstrap is not allowed (only the original volume needs it).
run kafka-controller-2 controller false || fail "Another controller does not start: $(cat "$T/out")"
grep -q -- '--no-initial-controllers$' "$T/calls" || fail 'A joining controller was formatted standalone'
grep -q '^launch node=3002 ' "$T/calls" || fail 'Wrong controller node ID'
run kafka-1 broker false || fail "A broker does not start: $(cat "$T/out")"
grep -q -- '--no-initial-controllers$' "$T/calls" || fail 'A broker was not formatted without initial controllers'
grep -qx "launch node=2 listeners=PLAINTEXT://0.0.0.0:9092 advertised=PLAINTEXT://kafka-1.kafka.infra.svc.cluster.local:9092 voters=unset cfg=$T/etc/kafka/server.properties" "$T/calls" \
  || fail "Unexpected broker launch: $(grep launch "$T/calls")"

# Existing storage with this identity starts without formatting (supports broker.id too).
run kafka-1 broker false || fail "A broker with its storage does not start: $(cat "$T/out")"
! grep -q '^kafka-storage' "$T/calls" || fail 'Existing storage was formatted again'
grep -q '^launch node=2 ' "$T/calls" || fail 'A broker with its storage did not launch'

mkdir -p "$T/data/kafka-0"
printf 'cluster.id=MkU3OEVBNTcwNTJENDM2Qk\nbroker.id=1\nversion=0\n' > "$T/data/kafka-0/meta.properties"
run kafka-0 broker false || fail "A migrated broker with broker.id=1 did not start: $(cat "$T/out")"
! grep -q '^kafka-storage' "$T/calls" || fail 'Migrated broker storage was formatted again'

refused() {
  local message="$1"; shift
  if run "$@"; then fail "Started: $*"; fi
  grep -q "$message" "$T/out" || fail "Expected '$message' for $*: $(cat "$T/out")"
  ! grep -q '^kafka-storage\|^launch' "$T/calls" || fail "Formatted or launched after refusing: $*"
}
rm -r "$T/data/kafka-0"
refused 'Original Kafka PVC is unformatted' kafka-0 broker false
rm -r "$T/data/kafka-controller-0"
refused 'Original Kafka PVC is unformatted' kafka-controller-0 controller false
meta kafka-2 MkU3OEVBNTcwNTJENDM2Qk 2
refused 'storage identity differs' kafka-2 broker true
meta kafka-2 OtherClusterIdentifier0 3
refused 'storage identity differs' kafka-2 broker true
mkdir -p "$T/data/kafka-controller-1"; echo data > "$T/data/kafka-controller-1/__cluster_metadata-0"
refused 'Kafka data exists without meta.properties' kafka-controller-1 controller true
refused 'separate controller/broker' kafka-0 broker,controller true
refused 'Unexpected Kafka ordinal' kafka-3 broker true
[[ "$(cat "$T/data/kafka-2/meta.properties")" == $'cluster.id=OtherClusterIdentifier0\nnode.id=3' ]] || fail 'Refused storage was changed'

printf '[PASS] Kafka startup never reformats storage\n'
