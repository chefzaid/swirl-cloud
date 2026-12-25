#!/usr/bin/env bash
# Shared installation of native Traefik ingress and optional co-located Tunnel.
set -euo pipefail
umask 077
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
# shellcheck source=lib/platform-identity.sh
source "$SCRIPT_DIR/lib/platform-identity.sh"
# shellcheck source=lib/helm-compat.sh
source "$SCRIPT_DIR/lib/helm-compat.sh"
# shellcheck source=../config/platform.env
source "$ROOT/config/platform.env"
fail() { printf '[ERROR] %s\n' "$*" >&2; exit 1; }
[[ $# == 0 ]] || { printf 'Usage: INGRESS_VALUES_FILE=rendered/config/traefik-values.yaml %s\n' "$0"; exit 0; }
platform_identity_load
platform_identity_defaults
VALUES="${INGRESS_VALUES_FILE:-$ROOT/config/traefik-values.yaml}"
[[ ! -L "$VALUES" ]] || fail "Refusing symlinked ingress values file: $VALUES"
NAMESPACE="${INGRESS_NAMESPACE:-infra}"
MODE="${HIGH_AVAILABILITY_ENABLED:-}"
# The origin mirrors the zone's HSTS inputs (configure-cloudflare.sh); with
# max-age 0 Traefik sends no Strict-Transport-Security header.
ENABLE_HSTS="${CLOUDFLARE_ENABLE_HSTS:-}"
HSTS_MAX_AGE="${CLOUDFLARE_HSTS_MAX_AGE:-}"
[[ "$ENABLE_HSTS" =~ ^(true|false)?$ ]] || fail 'CLOUDFLARE_ENABLE_HSTS must be true or false.'
[[ "$HSTS_MAX_AGE" =~ ^[0-9]*$ ]] || fail 'CLOUDFLARE_HSTS_MAX_AGE must be seconds as a whole number.'
state="$(kubectl get configmap swirl-cloud-public-ingress -n "$NAMESPACE" --ignore-not-found -o json)"
[[ -n "$state" ]] || state='{}'
stored_mode="$(jq -r '.data.mode // "direct"' <<< "$state")"
[[ -n "$MODE" ]] || { MODE=false; [[ "$stored_mode" != tunnel ]] || MODE=true; }
[[ "$MODE" =~ ^(true|false)$ ]] || fail 'HIGH_AVAILABILITY_ENABLED must be true or false.'
[[ "$stored_mode" != tunnel || "$MODE" == true ]] || fail 'Existing HA ingress cannot be downgraded by a single-node installer run.'
releases="$(helm list -n "$NAMESPACE" -o json)"
jq -e 'type == "array" and all(.[]; type == "object" and (.name | type) == "string")' <<< "$releases" >/dev/null || fail 'Helm returned an invalid release inventory.'
# With neither input a rerun keeps the deployed max-age, as the zone keeps its
# own; only a first installation uses the defaults.
if [[ -z "$ENABLE_HSTS$HSTS_MAX_AGE" ]] && jq -e 'any(.[]; .name == "traefik")' <<< "$releases" >/dev/null; then
    HSTS_MAX_AGE="$(kubectl get middlewares.traefik.io security-headers -n "$NAMESPACE" --ignore-not-found -o json | jq -r '.spec.headers.stsSeconds // 0')"
fi
HSTS_MAX_AGE="${HSTS_MAX_AGE:-$DEFAULT_CLOUDFLARE_HSTS_MAX_AGE}"
[[ "$HSTS_MAX_AGE" =~ ^[0-9]+$ ]] || fail 'The deployed security-headers Middleware has an invalid stsSeconds.'
[[ "${ENABLE_HSTS:-true}" == true ]] || HSTS_MAX_AGE=0
# K3s publishes Traefik on the node's own address, so web traffic is forwarded
# to the pod and never meets the host firewall's Cloudflare-only INPUT rules:
# only Traefik's NetworkPolicy can refuse other sources. Once the origin is
# locked to Cloudflare (CLOUDFLARE_LOCK_ORIGIN), it admits Cloudflare's networks
# alone; without the input a rerun keeps the lock configure-cloudflare.sh
# recorded, as node-firewall.sh does, and a local installation stays open.
EDGE_ONLY="${INGRESS_EDGE_ONLY:-}"
ORIGIN_LOCK_FILE="${ORIGIN_LOCK_FILE:-/etc/swirl-cloud/cloudflare-proxy-only}"
[[ "$EDGE_ONLY" =~ ^(true|false)?$ ]] || fail 'INGRESS_EDGE_ONLY must be true or false.'
if [[ "${SERVER_EXPOSURE:-}" == local ]]; then
    EDGE_ONLY=false
elif [[ -z "$EDGE_ONLY" ]]; then
    EDGE_ONLY=false
    root_command=()
    [[ $EUID -eq 0 ]] || root_command=(sudo)
    if "${root_command[@]}" test -f "$ORIGIN_LOCK_FILE"; then
        EDGE_ONLY=true
    fi
fi
temporary="$(mktemp -d /tmp/swirl-cloud-ingress.XXXXXX)"
trap 'rm -rf -- "$temporary"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
args=()
# Behind the HA tunnel no address outside the cluster reaches Traefik.
public_sources='[]'
if [[ "$MODE" == true ]]; then
    HIGH_AVAILABILITY_ENABLED=true "$SCRIPT_DIR/reconcile-cluster-topology.sh" --print-longhorn-replicas >/dev/null
    if [[ -n "${CLOUDFLARE_API_TOKEN:-}" ]] || ! kubectl get secret cloudflare-tunnel -n "$NAMESPACE" >/dev/null 2>&1; then
        python3 "$SCRIPT_DIR/configure-cloudflare-tunnel.py" --namespace "$NAMESPACE"
    else
        [[ "$stored_mode" == tunnel ]] || fail 'Tunnel credentials exist without a managed tunnel identity; reconcile with a Cloudflare token.'
    fi
    args+=(--values "$ROOT/config/traefik-ha-values.yaml")
else
    # Trust only the edge addresses, never an entire node or pod network.
    curl --fail --silent --show-error --connect-timeout 10 --max-time 30 https://www.cloudflare.com/ips-v4 > "$temporary/edge.txt"
    printf '\n' >> "$temporary/edge.txt"
    curl --fail --silent --show-error --connect-timeout 10 --max-time 30 https://www.cloudflare.com/ips-v6 >> "$temporary/edge.txt"
    python3 - "$temporary/edge.txt" "$temporary/trust.json" "$EDGE_ONLY" "$temporary/public.json" <<'PY'
import ipaddress, json, sys
from pathlib import Path
networks = sorted({str(ipaddress.ip_network(line.strip())) for line in Path(sys.argv[1]).read_text().splitlines() if line.strip()})
if not networks or any(ipaddress.ip_network(value).prefixlen == 0 for value in networks):
    raise SystemExit('Cloudflare returned an invalid trusted proxy inventory')
Path(sys.argv[2]).write_text(json.dumps({'ports': {name: {'forwardedHeaders': {'trustedIPs': networks}} for name in ('web', 'websecure')}}))
# K3s's policy controller here is IPv4-only, like the Service.
public = [value for value in networks if ipaddress.ip_network(value).version == 4] if sys.argv[3] == 'true' else ['0.0.0.0/0']
if not public:
    raise SystemExit('Cloudflare returned no IPv4 network to admit')
Path(sys.argv[4]).write_text(json.dumps(public))
PY
    args+=(--values "$temporary/trust.json")
    public_sources="$(cat "$temporary/public.json")"
fi
# Fill in the TLS Secret name (also for direct runs of this helper) and the
# HSTS max-age, which only this step resolves, and add Traefik's own
# NetworkPolicy for its web entry points. It admits pods too, so that alone,
# before Argo CD applies the chart's traefik-entry-points (pods and private
# networks), it never cuts the cluster's own clients off.
python3 - "$VALUES" "$temporary/base.yaml" "$TLS_SECRET_NAME" "$HSTS_MAX_AGE" "$NAMESPACE" "$public_sources" "$MODE" <<'PY'
import json
from pathlib import Path
import sys
import yaml
text = Path(sys.argv[1]).read_text().replace('__TLS_SECRET_NAME__', sys.argv[3])
values = yaml.safe_load(text.replace('__HSTS_MAX_AGE__', str(int(sys.argv[4]))))
sources = [{'namespaceSelector': {}}] + [{'ipBlock': {'cidr': cidr}} for cidr in json.loads(sys.argv[6])]
values.setdefault('extraObjects', []).append({
    'apiVersion': 'networking.k8s.io/v1', 'kind': 'NetworkPolicy',
    'metadata': {'name': 'traefik-public-sources', 'namespace': sys.argv[5]},
    'spec': {'podSelector': {'matchLabels': {'app.kubernetes.io/name': 'traefik'}}, 'policyTypes': ['Ingress'],
             'ingress': [{'from': sources, 'ports': [{'port': values['ports'][name]['port'], 'protocol': 'TCP'}
                                                     for name in ('web', 'websecure')]}]}})
if sys.argv[7] == 'true':
    # In HA mode the Traefik DaemonSet runs cloudflared, which opens outbound
    # QUIC/HTTP2 tunnels to Cloudflare's edge on 7844 and API checks on 443.
    values['extraObjects'].append({
        'apiVersion': 'networking.k8s.io/v1', 'kind': 'NetworkPolicy',
        'metadata': {'name': 'traefik-ha-tunnel-egress', 'namespace': sys.argv[5]},
        'spec': {'podSelector': {'matchLabels': {'app.kubernetes.io/name': 'traefik'}}, 'policyTypes': ['Egress'],
                 'egress': [{'to': [{'ipBlock': {'cidr': '0.0.0.0/0',
                                                 'except': ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10']}}],
                             'ports': [{'port': 7844, 'protocol': 'TCP'},
                                       {'port': 7844, 'protocol': 'UDP'},
                                       {'port': 443, 'protocol': 'TCP'}]}]}})
Path(sys.argv[2]).write_text(yaml.safe_dump(values, sort_keys=False))
PY
args=(--values "$temporary/base.yaml" "${args[@]}")
helm repo add traefik https://traefik.github.io/charts --force-update >/dev/null
helm_repo_update traefik >/dev/null
helm upgrade --install traefik traefik/traefik \
    --namespace "$NAMESPACE" --version "${TRAEFIK_CHART_VERSION:-$DEFAULT_TRAEFIK_CHART_VERSION}" \
    --reset-values "${args[@]}" "${HELM_APPLY[@]}" "${HELM_WAIT[@]}" --timeout "${INGRESS_HELM_TIMEOUT:-$DEFAULT_INGRESS_HELM_TIMEOUT}"
if [[ "$MODE" == true ]]; then
    printf '[INFO] HA ingress is ready. Run configure-cloudflare.sh to publish the tunnel CNAMEs.\n'
fi
