# shellcheck shell=bash
# DNS before ACME orders (ADR 0042): Let's Encrypt validates each platform host over
# HTTP-01, so every name must resolve to this server first. Without a DNS provider
# API the operator creates the records; this waits for them, within a bound, so a
# missing record does not spend failed validations. Callers provide info and warn.

# acme_platform_hosts K8S_DIR TLS_SECRET_NAME APPS_ENABLED: the hosts the rendered
# platform (and corp) Ingresses serve with the platform certificate, one per line,
# as k8s/templates/acme-certificates.yaml orders them.
acme_platform_hosts() {
    python3 - "$1" "$2" "$3" <<'PY'
import sys
from pathlib import Path
import yaml

root, secret, apps = Path(sys.argv[1]), sys.argv[2], sys.argv[3] == "true"
hosts = set()
for folder in ("platform", "corp") if apps else ("platform",):
    for path in sorted((root / folder).glob("*.yaml")):
        for document in yaml.safe_load_all(path.read_text()):
            if isinstance(document, dict) and document.get("kind") == "Ingress":
                for tls in document.get("spec", {}).get("tls") or []:
                    if tls.get("secretName") == secret:
                        hosts.update(tls.get("hosts") or [])
print("\n".join(sorted(hosts)))
PY
}

# acme_wait_for_dns SECONDS HOST...: returns 0 once every host resolves, else warns
# with the names still missing after SECONDS and returns 1.
acme_wait_for_dns() {
    local limit="$1" deadline host missing=()
    shift
    deadline=$((SECONDS + limit))
    while :; do
        missing=()
        for host in "$@"; do
            getent ahosts "$host" >/dev/null 2>&1 || missing+=("$host")
        done
        (( ${#missing[@]} )) || return 0
        (( SECONDS < deadline )) || break
        info "Waiting for DNS records: ${missing[*]}"
        sleep "${ACME_DNS_POLL_SECONDS:-15}"
    done
    warn "These names do not resolve yet: ${missing[*]}. Create A (and AAAA) records pointing at this server; cert-manager retries until they do."
    return 1
}
