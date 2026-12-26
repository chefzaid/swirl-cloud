#!/usr/bin/env python3
"""Read-only live verifier for the Swirl Cloud Control Plane & Web Console pod (TODO §67).

Verifies `/v1/health`, OpenAPI 3.1 contract completeness, strict CSP headers on
`/console/`, zero-CDN HTML, 30-page offline Help Center, all four catalogues,
live Prometheus compliance scores, NIST OSCAL 1.2.3 (Catalog + SSP + Results),
Vanta/Drata/Copla connectors, and live cluster observability / Argo CD status.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from urllib.error import HTTPError
from urllib.request import Request, urlopen


def _verify_http(base_url: str, *, actor_email: str, actor_groups: str) -> dict:
    base = base_url.rstrip("/")
    hdr = {
        "X-Auth-Request-Email": actor_email,
        "X-Auth-Request-Groups": actor_groups,
    }

    def get_json(path: str, auth: bool = True) -> dict:
        req = Request(base + path, headers=hdr if auth else {})
        with urlopen(req, timeout=15) as resp:
            assert resp.status == 200, f"{path} returned {resp.status}"
            assert resp.headers.get("X-Content-Type-Options") == "nosniff", f"{path} missing nosniff header"
            assert resp.headers.get("Cache-Control") == "no-store", f"{path} missing no-store header"
            return json.loads(resp.read(16 * 1024 * 1024).decode("utf-8"))

    def post_json(path: str, payload: dict, auth: bool = True) -> dict:
        h = {**(hdr if auth else {}), "Content-Type": "application/json"}
        req = Request(base + path, data=json.dumps(payload).encode("utf-8"), headers=h, method="POST")
        with urlopen(req, timeout=15) as resp:
            assert resp.status == 200, f"POST {path} returned {resp.status}"
            return json.loads(resp.read(16 * 1024 * 1024).decode("utf-8"))

    health = get_json("/v1/health", auth=False)
    openapi = get_json("/v1/openapi.json", auth=False)
    docs = get_json("/v1/docs", auth=False)
    addons = get_json("/v1/catalog/addons", auth=False)
    mkt = get_json("/v1/catalog/marketplace-apps", auth=False)
    ai = get_json("/v1/catalog/ai-models", auth=False)
    runtimes = get_json("/v1/catalog/runtimes", auth=False)
    price_promise = get_json("/v1/price-promise", auth=False)
    rate_card = get_json("/v1/pricing/rate-card", auth=True)
    driver_caps = get_json("/v1/driver/capabilities", auth=True)
    sync_status = get_json("/v1/sync/status", auth=True)
    drift_status = get_json("/v1/drift/status", auth=True)
    image_manifests = get_json("/v1/images/manifests", auth=True)
    ai_openai_models = get_json("/v1/ai/openai/models", auth=True)
    ai_usage = get_json("/v1/ai/usage", auth=True)
    catalog_packages = get_json("/v1/catalog/packages", auth=True)
    catalog_modules = get_json("/v1/catalog/modules", auth=True)
    catalog_module_slugs = {m.get("slug") for m in (catalog_modules.get("modules") or [])}
    rag_docs = get_json("/v1/projects/acme/smoke/rag/documents", auth=True)
    focus_export = get_json("/v1/projects/acme/smoke/focus", auth=True)
    ai_deploy_preview = post_json("/v1/projects/acme/smoke/ai/deploy-model", {
        "model_id": "mistral-small-3.1-24b", "quantization": "q4_k_m", "air_gapped": True,
    })
    ai_train_preview = post_json("/v1/projects/acme/smoke/ai/training/compile", {
        "name": "probe-lora", "base_model": "mistral-small-3.1-24b", "dataset_uri": "s3://acme-smoke/ds.jsonl", "gpus": 1,
    })
    vmware_preview = post_json("/v1/migrations/vmware/plan", {
        "org_id": "acme", "project_id": "smoke",
        "vms": [{"name": "probe-vm", "guest_os": "Ubuntu 24.04", "vcpus": 2, "memory_mib": 4096, "disks_gib": [40]}],
    })
    ws_query_ticket_refused = False
    try:
        with urlopen(Request(base + "/v1/vms/res_probe/console/serial?ticket=leak", headers=hdr), timeout=10):
            pass
    except HTTPError as exc:
        with exc:
            ws_query_ticket_refused = (exc.code == 400)
    ws_cross_origin_refused = False
    try:
        ws_evil_hdr = {
            **hdr,
            "Upgrade": "websocket",
            "Connection": "Upgrade",
            "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",
            "Origin": "https://evil.example",
        }
        with urlopen(Request(base + "/v1/vms/res_probe/console/serial", headers=ws_evil_hdr), timeout=10):
            pass
    except HTTPError as exc:
        with exc:
            ws_cross_origin_refused = (exc.code == 403)
    assert ws_cross_origin_refused, "Cross-origin WebSocket upgrade must be refused with HTTP 403"

    comp_live = get_json("/v1/compliance/live", auth=True)
    oscal_pack = get_json("/v1/compliance/oscal", auth=True)
    vanta = get_json("/v1/compliance/connector?target=vanta", auth=True)
    obs = get_json("/v1/observability/cluster", auth=True)
    live_status = get_json("/v1/live/status", auth=True)
    live_triage = get_json("/v1/live/incidents/triage", auth=True)
    live_apps = get_json("/v1/live/apps", auth=True)
    live_matrix = get_json("/v1/live/apps/environments", auth=True)
    live_dr = get_json("/v1/live/dr/readiness", auth=True)
    live_topo = get_json("/v1/live/topology/graph", auth=True)
    live_preflight = get_json("/v1/live/deploy/preflight", auth=True)
    live_audit_pack = get_json("/v1/live/compliance/audit-pack", auth=True)
    live_iam_sess = get_json("/v1/live/iam/sessions/summary", auth=True)
    live_drain = get_json("/v1/live/cluster/drain-readiness", auth=True)
    live_cm_diff = get_json("/v1/live/configmaps/diff", auth=True)
    live_rules = get_json("/v1/live/alerts/rules", auth=True)
    live_throttling = get_json("/v1/live/workloads/throttling", auth=True)
    live_dora = get_json("/v1/live/dora/metrics", auth=True)
    live_api_m = get_json("/v1/live/api/metrics", auth=True)
    live_cj_h = get_json("/v1/live/cronjobs/health", auth=True)
    live_st_h = get_json("/v1/live/storage/health", auth=True)
    live_np_a = get_json("/v1/live/networkpolicies/audit", auth=True)
    live_pm = get_json("/v1/live/incidents/postmortem?hours=24", auth=True)
    live_sa = get_json("/v1/live/services/audit", auth=True)
    live_fc = get_json("/v1/live/observability/capacity-forecast", auth=True)
    live_es_a = get_json("/v1/live/vault/externalsecrets/audit", auth=True)
    live_sov = get_json("/v1/live/sovereignty/scorecard", auth=True)
    live_age = get_json("/v1/live/workloads/age-audit", auth=True)
    live_qa = get_json("/v1/live/quotas/audit", auth=True)
    live_wd = get_json("/v1/live/slo/weekly-digest", auth=True)
    live_eff = get_json("/v1/live/workloads/efficiency", auth=True)
    live_hm = get_json("/v1/live/health/matrix", auth=True)
    live_rb = get_json("/v1/live/incidents/runbooks", auth=True)
    live_caps = get_json("/v1/live/capabilities", auth=True)
    live_evs = get_json("/v1/live/events/summary", auth=True)
    live_stuck = get_json("/v1/live/workloads/stuck-pods", auth=True)
    live_card = get_json("/v1/live/prometheus/cardinality", auth=True)
    live_drift = get_json("/v1/live/argocd/drift", auth=True)
    live_probes = get_json("/v1/live/workloads/probes-audit", auth=True)
    live_noise = get_json("/v1/live/alerts/noise", auth=True)
    live_bk_aud = get_json("/v1/live/storage/backups/audit", auth=True)
    live_sa_aud = get_json("/v1/live/security/serviceaccounts", auth=True)
    live_img_pol = get_json("/v1/live/security/image-policy", auth=True)
    live_rt_aud = get_json("/v1/live/routing/audit", auth=True)
    live_ds_sat = get_json("/v1/live/datastores/saturation", auth=True)
    live_ro_aud = get_json("/v1/live/workloads/rollouts-audit", auth=True)
    live_sec_p = get_json("/v1/live/security/posture", auth=True)
    live_waste = get_json("/v1/live/finops/waste", auth=True)
    live_lim = get_json("/v1/live/workloads/limits-audit", auth=True)
    live_drr = get_json("/v1/live/dr/report", auth=True)
    live_cif = get_json("/v1/live/gitlab/ci/failures", auth=True)
    assert all(f.get("id") is not None for f in (live_cif.get("recentFailures") or [])), f"null pipeline id in live_cif: {live_cif.get('recentFailures')}"
    live_br = get_json("/v1/live/topology/blast-radius?namespace=apps", auth=True)
    live_hsec = get_json("/v1/live/host/security", auth=True)
    live_ho = get_json("/v1/live/sre/handover", auth=True)
    live_pdb = get_json("/v1/live/cluster/pdb-audit", auth=True)
    live_cma = get_json("/v1/live/configmaps/audit", auth=True)
    live_asum = get_json("/v1/live/audit/summary", auth=True)
    live_eph = get_json("/v1/live/storage/ephemeral", auth=True)
    live_slow = get_json("/v1/live/routing/slow-endpoints?window=1h", auth=True)
    live_ns_sum = get_json("/v1/live/namespaces/summary", auth=True)
    live_gl_rel = get_json("/v1/live/gitlab/releases", auth=True)
    live_notif = get_json("/v1/live/notifications/health", auth=True)
    live_boot = get_json("/v1/live/workloads/boot-times", auth=True)
    live_rperf = get_json("/v1/live/prometheus/rules-perf", auth=True)
    live_tlsa = get_json("/v1/live/routing/tls-audit", auth=True)
    live_par = get_json("/v1/live/apps/parity", auth=True)
    live_ps = get_json("/v1/live/platform/scorecard", auth=True)
    live_wev = get_json("/v1/live/events/warnings", auth=True)
    live_nd = get_json("/v1/live/network/drops", auth=True)
    live_si = get_json("/v1/live/storage/iops", auth=True)
    live_rc = get_json("/v1/live/security/rotation-calendar", auth=True)
    live_ml = get_json("/v1/live/workloads/memory-leaks", auth=True)
    live_hr = get_json("/v1/live/workloads/headroom", auth=True)
    live_pj = get_json("/v1/live/prometheus/jobs", auth=True)
    live_cs = get_json("/v1/live/cronjobs/schedule", auth=True)
    live_ex = get_json("/v1/live/exit/checklist", auth=True)
    live_priv = get_json("/v1/live/security/privileges", auth=True)
    live_gs = get_json("/v1/live/observability/golden-signals", auth=True)
    live_cpul = get_json("/v1/live/workloads/cpu-limits", auth=True)
    live_apis = get_json("/v1/live/cluster/apiserver", auth=True)
    live_tlsc = get_json("/v1/live/security/tls-compliance", auth=True)
    live_fsav = get_json("/v1/live/finops/savings-summary", auth=True)
    live_cr = get_json("/v1/live/workloads/crash-rate", auth=True)
    live_sf = get_json("/v1/live/storage/forecast", auth=True)
    live_av = get_json("/v1/live/argocd/velocity", auth=True)
    live_rtb = get_json("/v1/live/workloads/runtimes", auth=True)
    live_rsli = get_json("/v1/live/routing/sli", auth=True)
    live_rsum = get_json("/v1/live/readiness/summary", auth=True)
    live_lrj = get_json("/v1/live/storage/recurring-jobs", auth=True)
    live_mnt = get_json("/v1/live/storage/mounts", auth=True)
    live_ph = get_json("/v1/live/probes/history?window=6h", auth=True)
    live_chg = get_json("/v1/live/workloads/changes?hours=24", auth=True)
    live_den = get_json("/v1/live/cluster/density", auth=True)
    live_trm = get_json("/v1/live/workloads/termination-reasons", auth=True)
    live_orp = get_json("/v1/live/routing/orphans", auth=True)
    live_krn = get_json("/v1/live/host/kernel", auth=True)
    live_exd = get_json("/v1/live/compliance/executive-digest", auth=True)
    live_vem = get_json("/v1/live/vault/externalsecrets/map", auth=True)
    live_sc = get_json("/v1/live/storage/classes", auth=True)
    live_gb = get_json("/v1/live/gitlab/branches", auth=True)
    live_ar = get_json("/v1/live/alerts/routing", auth=True)
    live_reg = get_json("/v1/live/security/registries", auth=True)
    live_pal = get_json("/v1/live/prometheus/alerts-state", auth=True)
    live_rerr = get_json("/v1/live/routing/errors", auth=True)
    live_unr = get_json("/v1/live/workloads/unready", auth=True)
    live_lhr = get_json("/v1/live/storage/replicas", auth=True)
    live_sck = get_json("/v1/live/control-plane/self-check", auth=True)
    live_irp = get_json("/v1/live/iam/realm-policy", auth=True)
    live_qh = get_json("/v1/live/quotas/headroom", auth=True)
    live_lc = get_json("/v1/live/security/capabilities", auth=True)
    live_bf = get_json("/v1/live/storage/backups/footprint", auth=True)
    live_pth = get_json("/v1/live/prometheus/targets/health", auth=True)
    live_inv = get_json("/v1/live/inventory/export", auth=True)
    live_wsa = get_json("/v1/live/security/workloads-sa", auth=True)
    live_tsdb = get_json("/v1/live/prometheus/tsdb", auth=True)
    live_nt = get_json("/v1/live/network/top-talkers", auth=True)
    live_wo = get_json("/v1/live/reports/weekly-ops", auth=True)
    live_evt = get_json("/v1/live/events/timeline?limit=30", auth=True)
    live_ima = get_json("/v1/live/security/image-ages", auth=True)
    live_ping = get_json("/v1/live/prometheus/ingestion", auth=True)
    live_svp = get_json("/v1/live/routing/service-ports", auth=True)
    live_lat = get_json("/v1/live/status/latency", auth=True)
    live_dna = get_json("/v1/live/network/dns-audit", auth=True)
    live_cmu = get_json("/v1/live/configmaps/usage", auth=True)
    live_hmb = get_json("/v1/live/host/memory-breakdown", auth=True)
    live_agv = get_json("/v1/live/argocd/governance", auth=True)
    live_capd = get_json("/v1/live/catalog/capabilities", auth=True)
    live_pss = get_json("/v1/live/security/pss-labels", auth=True)
    live_sil = get_json("/v1/live/alerts/silences-audit", auth=True)
    live_stg = get_json("/v1/live/workloads/strategies", auth=True)
    live_cjd = get_json("/v1/live/cronjobs/durations", auth=True)
    live_sls = get_json("/v1/live/slo/summary", auth=True)
    live_wls = get_json("/v1/live/workloads/stability", auth=True)
    live_hfs = get_json("/v1/live/host/filesystems", auth=True)
    live_cis = get_json("/v1/live/certificates/issuers", auth=True)
    live_acv = get_json("/v1/live/alerts/coverage", auth=True)
    live_ocv = get_json("/v1/live/observability/coverage", auth=True)
    live_inc = get_json("/v1/live/workloads/init-containers", auth=True)
    live_hnc = get_json("/v1/live/host/nics", auth=True)
    live_unm = get_json("/v1/live/argocd/unmanaged", auth=True)
    live_vmnt = get_json("/v1/live/vault/mounts", auth=True)
    live_scov = get_json("/v1/live/workloads/sidecars", auth=True)
    live_sap = get_json("/v1/live/prometheus/scrape-annotations", auth=True)
    live_ovc = get_json("/v1/live/cluster/overcommit", auth=True)
    live_shd = get_json("/v1/live/workloads/shutdown-safety", auth=True)
    live_glh = get_json("/v1/live/gitlab/hygiene", auth=True)
    live_pcrt = get_json("/v1/live/platform/certificate", auth=True)
    live_ndt = get_json("/v1/live/cluster/nodes/detail", auth=True)
    live_imt = get_json("/v1/live/security/image-tags", auth=True)
    live_adl = get_json("/v1/live/alerts/delivery", auth=True)
    live_hap = get_json("/v1/live/workloads/ha-posture", auth=True)
    live_eda = get_json("/v1/live/storage/emptydir-audit", auth=True)
    live_rlr = get_json("/v1/live/routing/rate-limits", auth=True)
    live_ehg = get_json("/v1/live/workloads/env-complexity", auth=True)
    live_pch = get_json("/v1/live/prometheus/churn", auth=True)
    live_hts = get_json("/v1/live/host/time-sync", auth=True)
    live_exp = get_json("/v1/live/executive/pulse", auth=True)
    live_cpr = get_json("/v1/live/routing/container-ports", auth=True)
    live_wlb = get_json("/v1/live/workloads/labels-audit", auth=True)
    live_hcb = get_json("/v1/live/host/cpu-breakdown", auth=True)
    live_brt = get_json("/v1/live/workloads/burst-ratios", auth=True)
    live_avel = get_json("/v1/live/audit/velocity", auth=True)
    live_pdbsafe = get_json("/v1/live/workloads/pdb-safety", auth=True)
    live_att = get_json("/v1/live/storage/attachments", auth=True)
    live_prl = get_json("/v1/live/prometheus/rule-latency", auth=True)
    live_tlsp = get_json("/v1/live/routing/tls-posture", auth=True)
    live_rv = get_json("/v1/live/workloads/restart-velocity", auth=True)
    live_cdh = get_json("/v1/live/network/coredns-health", auth=True)
    live_cjc = get_json("/v1/live/cronjobs/collisions", auth=True)
    live_rfs = get_json("/v1/live/security/readonly-rootfs", auth=True)
    live_dio = get_json("/v1/live/host/disk-io", auth=True)
    live_stp = get_json("/v1/live/workloads/startup-probes", auth=True)
    live_tsc = get_json("/v1/live/workloads/topology-spread", auth=True)
    live_ami = get_json("/v1/live/alerts/mute-intervals", auth=True)
    live_nsh = get_json("/v1/live/cluster/namespaces-health", auth=True)
    live_tcp = get_json("/v1/live/host/tcp-states", auth=True)
    live_psc = get_json("/v1/live/platform/domains-scorecard", auth=True)
    live_unb = get_json("/v1/live/workloads/unbounded", auth=True)
    live_snp = get_json("/v1/live/storage/snapshots-audit", auth=True)
    live_icf = get_json("/v1/live/routing/ingress-conflicts", auth=True)
    live_psl = get_json("/v1/live/prometheus/scrape-latency", auth=True)
    live_hmp = get_json("/v1/live/host/memory-pressure", auth=True)
    live_rsd = get_json("/v1/live/workloads/replicaset-debt", auth=True)
    live_jhy = get_json("/v1/live/workloads/job-hygiene", auth=True)
    live_ssl = get_json("/v1/live/routing/service-selectors", auth=True)
    live_amh = get_json("/v1/live/alerts/engine-health", auth=True)
    live_sys = get_json("/v1/live/host/systemd-health", auth=True)
    live_pri = get_json("/v1/live/workloads/priority-audit", auth=True)
    live_lra = get_json("/v1/live/cluster/limitranges-audit", auth=True)
    live_esf = get_json("/v1/live/vault/es-freshness", auth=True)
    live_oom = get_json("/v1/live/workloads/oom-radar", auth=True)
    live_hka = get_json("/v1/live/host/kernel-activity", auth=True)
    live_isk = get_json("/v1/live/workloads/image-skew", auth=True)
    live_pvc = get_json("/v1/live/storage/pvc-health", auth=True)
    live_ela = get_json("/v1/live/routing/edge-latency", auth=True)
    live_prh = get_json("/v1/live/prometheus/rules-health", auth=True)
    live_htf = get_json("/v1/live/host/thermals-fds", auth=True)
    live_nshr = get_json("/v1/live/workloads/node-share", auth=True)
    live_spin = get_json("/v1/live/workloads/scheduling-pins", auth=True)
    live_wal = get_json("/v1/live/prometheus/wal-health", auth=True)
    live_npm = get_json("/v1/live/network/netpol-matrix", auth=True)
    live_gcq = get_json("/v1/live/gitlab/ci-queue", auth=True)
    live_hns = get_json("/v1/live/security/host-namespaces", auth=True)
    live_evc = get_json("/v1/live/workloads/evictions", auth=True)
    live_tep = get_json("/v1/live/routing/entrypoints", auth=True)
    live_pju = get_json("/v1/live/prometheus/jobs-up", auth=True)
    live_nst = get_json("/v1/live/host/net-stack", auth=True)
    live_pls = get_json("/v1/live/security/pull-secrets", auth=True)
    live_dsa = get_json("/v1/live/workloads/daemonsets-audit", auth=True)
    live_ssa = get_json("/v1/live/workloads/statefulsets-audit", auth=True)
    live_prt = get_json("/v1/live/prometheus/runtime-health", auth=True)
    live_rom = get_json("/v1/live/host/ro-mounts", auth=True)
    live_tpd = get_json("/v1/live/workloads/terminating-pods", auth=True)
    live_ipr = get_json("/v1/live/routing/ingress-ports", auth=True)
    live_brp = get_json("/v1/live/storage/backup-rpo", auth=True)
    live_prg = get_json("/v1/live/prometheus/rule-groups", auth=True)
    live_oow = get_json("/v1/live/host/oom-watchdog", auth=True)
    live_cst = get_json("/v1/live/workloads/container-states", auth=True)
    live_asp = get_json("/v1/live/argocd/sync-policies", auth=True)
    live_saf = get_json("/v1/live/routing/service-affinity", auth=True)
    live_amr = get_json("/v1/live/alerts/am-resources", auth=True)
    live_hcf = get_json("/v1/live/host/cpu-freq", auth=True)
    live_ple = get_json("/v1/live/workloads/pull-errors", auth=True)
    live_dph = get_json("/v1/live/workloads/deployments-health", auth=True)
    live_bki = get_json("/v1/live/storage/backups-inventory", auth=True)
    live_pqe = get_json("/v1/live/prometheus/query-errors", auth=True)
    live_clk = get_json("/v1/live/host/clocksource", auth=True)
    live_ccu = get_json("/v1/live/finops/cpu-utilization", auth=True)
    live_pne = get_json("/v1/live/network/pod-errors", auth=True)
    live_k3o = get_json("/v1/live/cluster/k3s-overhead", auth=True)
    live_nst2 = get_json("/v1/live/network/ns-topology", auth=True)
    live_hdh = get_json("/v1/live/host/disk-headroom", auth=True)
    live_mmu = get_json("/v1/live/finops/mem-utilization", auth=True)
    live_vsn = get_json("/v1/live/storage/volume-snapshots", auth=True)
    live_qst = get_json("/v1/live/quotas/saturation", auth=True)
    live_anl = get_json("/v1/live/alerts/notify-latency", auth=True)
    live_pmf = get_json("/v1/live/platform/manifest", auth=True)
    live_uid = get_json("/v1/live/security/uid-audit", auth=True)
    live_pto = get_json("/v1/live/workloads/probe-timeouts", auth=True)
    live_sev = get_json("/v1/live/storage/engine-versions", auth=True)
    live_pmf2 = get_json("/v1/live/prometheus/metric-families", auth=True)
    live_hep = get_json("/v1/live/host/ephemeral-ports", auth=True)
    live_pps = get_json("/v1/live/workloads/pull-policy-summary", auth=True)
    live_wch = get_json("/v1/live/routing/wildcard-hosts", auth=True)
    live_psp = get_json("/v1/live/prometheus/scrape-pools", auth=True)
    live_hcr = get_json("/v1/live/host/commit-ratio", auth=True)
    live_s500 = get_json("/v1/live/platform/seal-500", auth=True)
    live_wq = get_json("/v1/live/cluster/workqueues", auth=True)
    live_scm = get_json("/v1/live/security/seccomp-audit", auth=True)
    live_cjf = get_json("/v1/live/cronjobs/freshness", auth=True)
    live_rsm = get_json("/v1/live/routing/status-mix", auth=True)
    live_swa = get_json("/v1/live/host/swap-activity", auth=True)
    live_epl = get_json("/v1/live/storage/ephemeral-limits", auth=True)
    live_asa = get_json("/v1/live/security/automount-sa", auth=True)
    live_rlp = get_json("/v1/live/workloads/rollout-params", auth=True)
    live_slf = get_json("/v1/live/alerts/silences-forecast", auth=True)
    live_hir = get_json("/v1/live/host/interrupts", auth=True)
    live_lch = get_json("/v1/live/workloads/lifecycle-hooks", auth=True)
    live_hal = get_json("/v1/live/network/host-aliases", auth=True)
    live_vsc = get_json("/v1/live/storage/volume-security", auth=True)
    live_ctt = get_json("/v1/live/finops/cpu-throttling-top", auth=True)
    live_hdl = get_json("/v1/live/host/disk-latency", auth=True)
    live_naf = get_json("/v1/live/workloads/node-affinity", auth=True)
    live_ian = get_json("/v1/live/network/ingress-annotations", auth=True)
    live_prr = get_json("/v1/live/storage/pvc-resize-readiness", auth=True)
    live_mst = get_json("/v1/live/finops/mem-saturation-top", auth=True)
    live_hte = get_json("/v1/live/host/tcp-errors", auth=True)
    live_evs = get_json("/v1/live/workloads/env-sources", auth=True)
    live_eph = get_json("/v1/live/network/endpoints-health", auth=True)
    live_pvu = get_json("/v1/live/storage/pvc-utilization", auth=True)
    live_omh = get_json("/v1/live/observability/metrics-health", auth=True)
    live_hiob = get_json("/v1/live/host/io-bandwidth", auth=True)
    live_ipt = get_json("/v1/live/workloads/image-pull-times", auth=True)
    live_pcs = get_json("/v1/live/security/pod-capabilities-summary", auth=True)
    live_pvr = get_json("/v1/live/storage/pv-reclaim-audit", auth=True)
    live_scd = get_json("/v1/live/observability/scrape-cardinality", auth=True)
    live_htb = get_json("/v1/live/host/tcp-buffers", auth=True)
    live_pqm = get_json("/v1/live/workloads/pod-qos-matrix", auth=True)
    live_pcm = get_json("/v1/live/workloads/probe-coverage-matrix", auth=True)
    live_its = get_json("/v1/live/network/ingress-tls-secrets", auth=True)
    live_cst = get_json("/v1/live/finops/cpu-saturation-top", auth=True)
    live_clb = get_json("/v1/live/host/cpu-load-balance", auth=True)
    live_pag = get_json("/v1/live/workloads/pod-ages", auth=True)
    live_cii = get_json("/v1/live/workloads/container-images-inventory", auth=True)
    live_iba = get_json("/v1/live/network/ingress-backends-audit", auth=True)
    live_ncs = get_json("/v1/live/finops/namespace-cost-split", auth=True)
    live_hkp = get_json("/v1/live/host/kernel-pressure", auth=True)
    live_crg = get_json("/v1/live/workloads/container-resources-gap", auth=True)
    live_hpv = get_json("/v1/live/security/hostpath-volumes", auth=True)
    live_spm = get_json("/v1/live/network/service-ports-matrix", auth=True)
    live_ptl = get_json("/v1/live/observability/prom-targets-latency", auth=True)
    live_hne = get_json("/v1/live/host/network-errors", auth=True)
    live_pdc = get_json("/v1/live/workloads/pod-dns-config", auth=True)
    live_pug = get_json("/v1/live/security/pod-user-groups", auth=True)
    live_pam = get_json("/v1/live/storage/pvc-access-modes", auth=True)
    live_pwc = get_json("/v1/live/observability/prom-wal-compactions", auth=True)
    live_s550 = get_json("/v1/live/platform/seal-550", auth=True)
    live_prh = get_json("/v1/live/workloads/pod-restart-history", auth=True)
    live_pvt = get_json("/v1/live/workloads/pod-volume-types", auth=True)
    live_prg = get_json("/v1/live/security/pod-readiness-gates", auth=True)
    live_pmh = get_json("/v1/live/finops/pod-memory-headroom", auth=True)
    live_hma = get_json("/v1/live/host/memory-allocator", auth=True)
    live_cpd = get_json("/v1/live/workloads/container-probes-detail", auth=True)
    live_psi2 = get_json("/v1/live/security/pod-sysctls-ipc", auth=True)
    live_icl = get_json("/v1/live/network/ingress-classes", auth=True)
    live_pch = get_json("/v1/live/finops/pod-cpu-headroom", auth=True)
    live_hcs = get_json("/v1/live/host/context-switches", auth=True)
    live_caa = get_json("/v1/live/workloads/container-args-audit", auth=True)
    live_npd = get_json("/v1/live/security/networkpolicy-coverage-detail", auth=True)
    live_ljh = get_json("/v1/live/storage/longhorn-jobs-health", auth=True)
    live_pth = get_json("/v1/live/observability/prom-targets-health-summary", auth=True)
    live_hdt = get_json("/v1/live/host/disk-space-trends", auth=True)
    live_ptg = get_json("/v1/live/workloads/pod-termination-grace", auth=True)
    live_dra = get_json("/v1/live/workloads/deployment-replicas-audit", auth=True)
    live_poc = get_json("/v1/live/storage/pvc-orphan-claims", auth=True)
    live_psc2 = get_json("/v1/live/observability/prom-series-churn", auth=True)
    live_hub2 = get_json("/v1/live/host/uptime-boot-audit", auth=True)
    live_pps2 = get_json("/v1/live/workloads/pod-phase-summary", auth=True)
    live_pid2 = get_json("/v1/live/security/pod-image-digests", auth=True)
    live_ihi = get_json("/v1/live/network/ingress-hosts-inventory", auth=True)
    live_pars = get_json("/v1/live/observability/prom-alert-rules-summary", auth=True)
    live_hcsi = get_json("/v1/live/host/cpu-steal-iowait", auth=True)
    live_paa = get_json("/v1/live/workloads/pod-annotations-audit", auth=True)
    live_ssa = get_json("/v1/live/workloads/statefulset-storage-audit", auth=True)
    live_ess = get_json("/v1/live/security/externalsecrets-stores", auth=True)
    live_nrl = get_json("/v1/live/finops/namespace-requests-vs-limits", auth=True)
    live_hdi = get_json("/v1/live/host/disk-inodes-detail", auth=True)
    live_dst = get_json("/v1/live/workloads/daemonset-tolerations", auth=True)
    live_psu = get_json("/v1/live/security/pod-serviceaccount-usage", auth=True)
    live_ipt2 = get_json("/v1/live/network/ingress-path-types", auth=True)
    live_pns = get_json("/v1/live/observability/prom-scrape-targets-by-ns", auth=True)
    live_hnt = get_json("/v1/live/host/network-throughput-1h", auth=True)
    live_chl = get_json("/v1/live/workloads/cronjob-history-limits", auth=True)
    live_pas = get_json("/v1/live/security/pod-apparmor-selinux", auth=True)
    live_scp = get_json("/v1/live/storage/storageclass-parameters", auth=True)
    live_cus = get_json("/v1/live/finops/cluster-utilization-summary", auth=True)
    live_s400 = get_json("/v1/live/platform/seal-400-mcp", auth=True)
    live_pic = get_json("/v1/live/workloads/pod-init-containers", auth=True)
    live_nql = get_json("/v1/live/security/namespace-quotas-limitranges", auth=True)
    live_sci = get_json("/v1/live/network/service-clusterips", auth=True)
    live_pdh = get_json("/v1/live/observability/prom-targets-down-history", auth=True)
    live_hkl = get_json("/v1/live/host/kernel-limits", auth=True)
    live_pec = get_json("/v1/live/workloads/pod-ephemeral-containers", auth=True)
    live_phn = get_json("/v1/live/security/pod-host-ipc-pid-net", auth=True)
    live_lss = get_json("/v1/live/storage/longhorn-snapshot-sizes", auth=True)
    live_pws = get_json("/v1/live/observability/prom-wal-size", auth=True)
    live_s600 = get_json("/v1/live/platform/seal-600", auth=True)
    live_pnd = get_json("/v1/live/workloads/pod-node-distribution", auth=True)
    live_ppe = get_json("/v1/live/security/pod-privileged-escalation", auth=True)
    live_nps = get_json("/v1/live/network/networkpolicy-selectors", auth=True)
    live_npd2 = get_json("/v1/live/finops/namespace-pod-density", auth=True)
    live_hvp = get_json("/v1/live/host/vmstat-paging", auth=True)
    live_prp = get_json("/v1/live/workloads/pod-restart-policies", auth=True)
    live_prm = get_json("/v1/live/security/pod-readonly-mounts", auth=True)
    live_lvf = get_json("/v1/live/storage/longhorn-volume-frontends", auth=True)
    live_pas2 = get_json("/v1/live/observability/prom-alertmanager-status", auth=True)
    live_hdq = get_json("/v1/live/host/disk-queue-utilization", auth=True)
    live_pat = get_json("/v1/live/workloads/pod-automount-tokens", auth=True)
    live_ras = get_json("/v1/live/workloads/replicaset-active-summary", auth=True)
    live_itv = get_json("/v1/live/network/ingress-tls-versions", auth=True)
    live_pni = get_json("/v1/live/finops/pod-network-io-top", auth=True)
    live_hct = get_json("/v1/live/host/cpu-temperatures-power", auth=True)
    live_jca = get_json("/v1/live/workloads/job-completions-audit", auth=True)
    live_prn = get_json("/v1/live/security/pod-runas-nonroot", auth=True)
    live_idb = get_json("/v1/live/network/ingress-default-backends", auth=True)
    live_phr = get_json("/v1/live/observability/prom-http-requests", auth=True)
    live_hnd = get_json("/v1/live/host/time-ntp-drift", auth=True)
    live_pps3 = get_json("/v1/live/workloads/pod-pull-secrets-audit", auth=True)
    live_pcd = get_json("/v1/live/security/pod-capabilities-drop-all", auth=True)
    live_psu2 = get_json("/v1/live/storage/pvc-storageclass-usage", auth=True)
    live_nle = get_json("/v1/live/finops/namespace-limits-efficiency", auth=True)
    live_hfg = get_json("/v1/live/host/cpu-frequency-governor", auth=True)
    live_sl500 = get_json("/v1/live/platform/seal-loop-500", auth=True)
    live_psr = get_json("/v1/live/workloads/pod-startup-readiness", auth=True)
    live_psrd = get_json("/v1/live/security/pod-seccomp-runtime-default", auth=True)
    live_lrl = get_json("/v1/live/storage/longhorn-replica-locality", auth=True)
    live_pte = get_json("/v1/live/observability/prom-tsdb-head-efficiency", auth=True)
    live_ptm = get_json("/v1/live/workloads/pod-termination-message-audit", auth=True)
    live_prr2 = get_json("/v1/live/security/pod-readonly-rootfs-by-ns", auth=True)
    live_seb = get_json("/v1/live/network/service-endpoints-balance", auth=True)
    live_pdio = get_json("/v1/live/finops/pod-disk-io-top", auth=True)
    live_hmfn = get_json("/v1/live/host/memory-fragmentation-numa", auth=True)
    live_prre = get_json("/v1/live/workloads/pod-resource-requests-efficiency", auth=True)
    live_phpa = get_json("/v1/live/security/pod-host-ports-audit", auth=True)
    live_pvma = get_json("/v1/live/storage/pvc-volume-modes-audit", auth=True)
    live_pref = get_json("/v1/live/observability/prom-rule-eval-failures", auth=True)
    live_hfre = get_json("/v1/live/host/filesystem-readonly-errors", auth=True)
    live_dpd = get_json("/v1/live/workloads/deployment-progress-deadlines", auth=True)
    live_ppca = get_json("/v1/live/security/pod-privileged-containers-audit", auth=True)
    live_ibp = get_json("/v1/live/network/ingress-backend-ports", auth=True)
    live_nmrc = get_json("/v1/live/finops/namespace-memory-rss-vs-cache", auth=True)
    live_hntd = get_json("/v1/live/host/network-tcp-retransmits-detail", auth=True)
    live_pevd = get_json("/v1/live/workloads/pod-env-var-density", auth=True)
    live_ppmu = get_json("/v1/live/security/pod-proc-mount-and-umask", auth=True)
    live_lbfs = get_json("/v1/live/storage/longhorn-backup-freshness-sla", auth=True)
    live_pssl = get_json("/v1/live/observability/prom-scrape-sample-limits", auth=True)
    live_s650 = get_json("/v1/live/platform/seal-650", auth=True)
    live_pirb = get_json("/v1/live/workloads/pod-image-registries-breakdown", auth=True)
    live_esri = get_json("/v1/live/security/externalsecrets-refresh-intervals", auth=True)
    live_std = get_json("/v1/live/network/service-type-distribution", auth=True)
    live_ncts = get_json("/v1/live/finops/namespace-cpu-throttling-share", auth=True)
    live_hdips = get_json("/v1/live/host/disk-inode-pressure-summary", auth=True)
    live_csc = get_json("/v1/live/workloads/cronjob-schedule-catalog", auth=True)
    live_pvpa = get_json("/v1/live/security/pod-volumes-projected-audit", auth=True)
    live_pnd3 = get_json("/v1/live/storage/pvc-namespace-density", auth=True)
    live_ptre = get_json("/v1/live/observability/prom-targets-relabel-efficiency", auth=True)
    live_hccr = get_json("/v1/live/host/cpu-context-switch-rate", auth=True)
    live_pscc = get_json("/v1/live/workloads/pod-security-context-coverage", auth=True)
    live_ithm = get_json("/v1/live/network/ingress-tls-hosts-matrix", auth=True)
    live_lvei = get_json("/v1/live/storage/longhorn-volume-engine-images", auth=True)
    live_npe = get_json("/v1/live/finops/namespace-pvc-efficiency", auth=True)
    live_hnib = get_json("/v1/live/host/network-interface-bandwidth", auth=True)
    live_pqer = get_json("/v1/live/workloads/pod-qos-eviction-risk", auth=True)
    live_nper = get_json("/v1/live/security/networkpolicy-egress-rules", auth=True)
    live_prc = get_json("/v1/live/storage/pvc-resize-conditions", auth=True)
    live_ptsi = get_json("/v1/live/observability/prom-targets-scrape-intervals", auth=True)
    live_hkel = get_json("/v1/live/host/kernel-entropy-and-load", auth=True)
    live_prvn = get_json("/v1/live/workloads/pod-restart-velocity-by-ns", auth=True)
    live_phpin = get_json("/v1/live/security/pod-host-pid-ipc-net-summary", auth=True)
    live_itcem = get_json("/v1/live/network/ingress-tls-cert-expiry-map", auth=True)
    live_nmls = get_json("/v1/live/finops/namespace-memory-limits-slack", auth=True)
    live_hdils = get_json("/v1/live/host/disk-io-latency-summary", auth=True)
    live_sl550 = get_json("/v1/live/platform/seal-loop-550", auth=True)
    live_spr = get_json("/v1/live/workloads/statefulset-pod-readiness", auth=True)
    live_pippa = get_json("/v1/live/security/pod-image-pull-policy-audit", auth=True)
    live_btv = get_json("/v1/live/observability/blackbox-tls-versions", auth=True)
    live_hsba = get_json("/v1/live/host/systemd-and-boot-age", auth=True)
    live_dpr = get_json("/v1/live/workloads/daemonset-pod-readiness", auth=True)
    live_psag = get_json("/v1/live/security/pod-seccomp-and-apparmor-gap", auth=True)
    live_irlc = get_json("/v1/live/network/ingress-rate-limit-coverage", auth=True)
    live_bplt = get_json("/v1/live/observability/blackbox-probe-latency-top", auth=True)
    live_hmsz = get_json("/v1/live/host/memory-swap-and-zram", auth=True)
    live_pspa = get_json("/v1/live/workloads/pod-startup-probes-audit", auth=True)
    live_pwrg = get_json("/v1/live/security/pod-writable-rootfs-gaps", auth=True)
    live_lsct = get_json("/v1/live/storage/longhorn-snapshot-count-top", auth=True)
    live_pggm = get_json("/v1/live/observability/prom-go-goroutines-mem", auth=True)
    live_sm500 = get_json("/v1/live/platform/seal-500-mcp", auth=True)
    live_pnsa = get_json("/v1/live/workloads/pod-node-selector-audit", auth=True)
    live_prug = get_json("/v1/live/security/pod-runas-user-gaps", auth=True)
    live_itsr = get_json("/v1/live/network/ingress-tls-secret-refs", auth=True)
    live_nnbs = get_json("/v1/live/finops/namespace-network-bandwidth-split", auth=True)
    live_hdft = get_json("/v1/live/host/disk-filesystem-types", auth=True)
    live_ptgs = get_json("/v1/live/workloads/pod-termination-grace-summary", auth=True)
    live_pcag = get_json("/v1/live/security/pod-capabilities-added-gaps", auth=True)
    live_lvam = get_json("/v1/live/storage/longhorn-volume-access-modes", auth=True)
    live_ptjh = get_json("/v1/live/observability/prom-targets-by-job-health", auth=True)
    live_s700 = get_json("/v1/live/platform/seal-700", auth=True)
    live_pesr = get_json("/v1/live/workloads/pod-env-secret-refs-audit", auth=True)
    live_pasg = get_json("/v1/live/security/pod-automount-sa-gaps", auth=True)
    live_iai = get_json("/v1/live/network/ingress-annotations-inventory", auth=True)
    live_pcut = get_json("/v1/live/finops/pod-cpu-usage-top", auth=True)
    live_hdtit = get_json("/v1/live/host/disk-throughput-iops-top", auth=True)
    live_pics = get_json("/v1/live/workloads/pod-init-container-status", auth=True)
    live_phmg = get_json("/v1/live/security/pod-hostpath-mount-gaps", auth=True)
    live_pplg = get_json("/v1/live/storage/pvc-pending-or-lost-guard", auth=True)
    live_pmut = get_json("/v1/live/finops/pod-memory-usage-top", auth=True)
    live_hnss = get_json("/v1/live/host/network-socket-states", auth=True)
    live_pcra = get_json("/v1/live/workloads/pod-configmap-refs-audit", auth=True)
    live_ppeg = get_json("/v1/live/security/pod-privilege-escalation-gaps", auth=True)
    live_shi = get_json("/v1/live/network/service-headless-inventory", auth=True)
    live_pwrh = get_json("/v1/live/observability/prom-wal-replay-and-head", auth=True)
    live_hcur = get_json("/v1/live/host/cpu-user-sys-iowait-ratio", auth=True)
    live_prlg = get_json("/v1/live/workloads/pod-resource-limits-gaps", auth=True)
    live_esse = get_json("/v1/live/security/externalsecrets-sync-errors", auth=True)
    live_lvrc = get_json("/v1/live/storage/longhorn-volume-replica-count", auth=True)
    live_pafl = get_json("/v1/live/observability/prom-alert-rules-firing-list", auth=True)
    live_hdsf = get_json("/v1/live/host/disk-space-free-gib", auth=True)
    live_prrg = get_json("/v1/live/workloads/pod-resource-requests-gaps", auth=True)
    live_pdsu = get_json("/v1/live/security/pod-default-sa-usage", auth=True)
    live_ihpc = get_json("/v1/live/network/ingress-host-paths-count", auth=True)
    live_ncus = get_json("/v1/live/finops/namespace-cpu-usage-share", auth=True)
    live_hmais = get_json("/v1/live/host/memory-active-inactive-split", auth=True)
    live_sl600 = get_json("/v1/live/platform/seal-loop-600", auth=True)
    live_pesl = get_json("/v1/live/workloads/pod-ephemeral-storage-limits", auth=True)
    live_npse = get_json("/v1/live/security/namespace-pss-enforcement", auth=True)
    live_scda = get_json("/v1/live/storage/storageclass-default-audit", auth=True)
    live_crat = get_json("/v1/live/observability/coredns-rcodes-and-types", auth=True)
    live_dusa = get_json("/v1/live/workloads/deployment-update-strategy-audit", auth=True)
    live_pugs = get_json("/v1/live/security/pod-uid-gid-summary", auth=True)
    live_sso = get_json("/v1/live/network/service-selector-orphans", auth=True)
    live_te24 = get_json("/v1/live/observability/traefik-entrypoint-24h-codes", auth=True)
    live_hcss = get_json("/v1/live/host/cpu-softirq-steal-watch", auth=True)
    live_sm550 = get_json("/v1/live/platform/seal-550-mcp", auth=True)
    live_jtac = get_json("/v1/live/workloads/job-ttl-and-completions", auth=True)
    live_phad = get_json("/v1/live/security/pod-host-aliases-and-dns", auth=True)
    live_pouw = get_json("/v1/live/storage/pvc-orphan-unbound-watch", auth=True)
    live_pcbj = get_json("/v1/live/observability/prom-cardinality-by-job", auth=True)
    live_stus = get_json("/v1/live/workloads/statefulset-update-strategy", auth=True)
    live_paaa = get_json("/v1/live/security/pod-apparmor-annotations-audit", auth=True)
    live_ibsv = get_json("/v1/live/network/ingress-backend-services-verify", auth=True)
    live_ptdw = get_json("/v1/live/observability/prom-targets-down-watch", auth=True)
    live_hdq = get_json("/v1/live/host/disk-queue-in-flight-watch", auth=True)
    live_s750 = get_json("/v1/live/platform/seal-750", auth=True)
    live_dsus = get_json("/v1/live/workloads/daemonset-update-strategy", auth=True)
    live_pipn = get_json("/v1/live/security/pod-ipc-pid-net-matrix", auth=True)
    live_nmus = get_json("/v1/live/finops/namespace-memory-usage-share", auth=True)
    live_hnie = get_json("/v1/live/host/network-interface-errors-watch", auth=True)
    live_ppca = get_json("/v1/live/workloads/pod-priority-class-audit", auth=True)
    live_pvti = get_json("/v1/live/security/pod-volume-types-inventory", auth=True)
    live_setp = get_json("/v1/live/network/service-external-traffic-policy", auth=True)
    live_pscr = get_json("/v1/live/observability/prom-series-churn-rate", auth=True)
    live_hmps = get_json("/v1/live/host/memory-page-cache-and-slab", auth=True)
    live_pdca = get_json("/v1/live/workloads/pod-dns-config-audit", auth=True)
    live_pspn = get_json("/v1/live/security/pod-share-process-ns-audit", auth=True)
    live_pcut = get_json("/v1/live/storage/pvc-capacity-utilization-top", auth=True)
    live_psbw = get_json("/v1/live/observability/prom-storage-blocks-watch", auth=True)
    live_hcif = get_json("/v1/live/host/cpu-interrupts-and-forks-rate", auth=True)
    live_pasa = get_json("/v1/live/workloads/pod-affinity-and-spread-audit", auth=True)
    live_saip = get_json("/v1/live/security/serviceaccount-image-pull-secrets", auth=True)
    live_npde = get_json("/v1/live/network/networkpolicy-default-deny-egress", auth=True)
    live_prgd = get_json("/v1/live/observability/prom-rule-groups-duration", auth=True)
    live_hfsp = get_json("/v1/live/host/filesystem-space-pressure-top", auth=True)
    live_plha = get_json("/v1/live/workloads/pod-lifecycle-hooks-audit", auth=True)
    live_pevs = get_json("/v1/live/security/pod-env-valuefrom-sources", auth=True)
    live_ipta = get_json("/v1/live/network/ingress-path-types-audit", auth=True)
    live_bhsm = get_json("/v1/live/observability/blackbox-http-status-matrix", auth=True)
    live_hntw = get_json("/v1/live/host/network-tcp-established-and-tw", auth=True)
    live_prpa = get_json("/v1/live/workloads/pod-restart-policy-audit", auth=True)
    live_pfsg = get_json("/v1/live/security/pod-fsgroup-and-supplemental-gids", auth=True)
    live_piut = get_json("/v1/live/storage/pvc-inode-utilization-top", auth=True)
    live_phrr = get_json("/v1/live/observability/prom-http-requests-rate", auth=True)
    live_hdrw = get_json("/v1/live/host/disk-read-write-bytes-rate", auth=True)
    live_sl650 = get_json("/v1/live/platform/seal-loop-650", auth=True)
    live_pici = get_json("/v1/live/workloads/pod-init-container-images", auth=True)
    live_pcdm = get_json("/v1/live/security/pod-capabilities-drop-matrix", auth=True)
    live_sppa = get_json("/v1/live/network/service-ports-protocol-audit", auth=True)
    live_psew = get_json("/v1/live/observability/prom-scrape-errors-watch", auth=True)
    live_ptgd = get_json("/v1/live/workloads/pod-termination-grace-distribution", auth=True)
    live_prma = get_json("/v1/live/security/pod-readonly-mounts-audit", auth=True)
    live_ithc = get_json("/v1/live/network/ingress-tls-hosts-coverage", auth=True)
    live_pggw = get_json("/v1/live/observability/prom-go-gc-pause-watch", auth=True)
    live_hclp = get_json("/v1/live/host/cpu-load-per-core-ratio", auth=True)
    live_sm600 = get_json("/v1/live/platform/seal-600-mcp", auth=True)
    live_plrm = get_json("/v1/live/workloads/pod-liveness-readiness-matrix", auth=True)
    live_pape = get_json("/v1/live/security/pod-allow-priv-esc-matrix", auth=True)
    live_pscd = get_json("/v1/live/storage/pvc-storageclass-distribution", auth=True)
    live_ppfm = get_json("/v1/live/observability/prom-process-fds-and-mem", auth=True)
    live_prro = get_json("/v1/live/workloads/pod-resource-ratio-overcommit", auth=True)
    live_prnm = get_json("/v1/live/security/pod-runas-nonroot-matrix", auth=True)
    live_itsr = get_json("/v1/live/network/ingress-tls-secret-refs-audit", auth=True)
    live_ptsp = get_json("/v1/live/observability/prom-targets-scrape-pool-sizes", auth=True)
    live_hnsm = get_json("/v1/live/host/network-interface-speed-and-mtu", auth=True)
    live_s800 = get_json("/v1/live/platform/seal-800", auth=True)
    live_pqcm = get_json("/v1/live/workloads/pod-qos-class-matrix", auth=True)
    live_pspm = get_json("/v1/live/security/pod-seccomp-profile-matrix", auth=True)
    live_ndis = get_json("/v1/live/finops/namespace-disk-io-share", auth=True)
    live_hmvf = get_json("/v1/live/host/memory-vmstat-page-faults", auth=True)
    live_pefi = get_json("/v1/live/workloads/pod-env-from-inventory", auth=True)
    live_phpb = get_json("/v1/live/security/pod-hostpath-paths-breakdown", auth=True)
    live_ssaa = get_json("/v1/live/network/service-session-affinity-audit", auth=True)
    live_ptrw = get_json("/v1/live/observability/prom-tsdb-retention-watch", auth=True)
    live_hpcb = get_json("/v1/live/host/cpu-per-core-balance", auth=True)
    live_drha = get_json("/v1/live/workloads/deployment-revision-history-audit", auth=True)
    live_pidp = get_json("/v1/live/security/pod-image-digest-pinned-matrix", auth=True)
    live_lhsa = get_json("/v1/live/storage/longhorn-volume-size-and-actual", auth=True)
    live_pwss = get_json("/v1/live/observability/prom-wal-size-and-samples", auth=True)
    live_hdio = get_json("/v1/live/host/disk-iops-read-write-top", auth=True)
    live_pnaa = get_json("/v1/live/workloads/pod-node-affinity-audit", auth=True)
    live_prrm = get_json("/v1/live/security/pod-readonly-rootfs-matrix", auth=True)
    live_icds = get_json("/v1/live/network/ingress-class-distribution", auth=True)
    live_ptth = get_json("/v1/live/observability/prom-targets-scrape-timeout-headroom", auth=True)
    live_hmdw = get_json("/v1/live/host/memory-dirty-writeback-watch", auth=True)
    live_pcpi = get_json("/v1/live/workloads/pod-container-ports-inventory", auth=True)
    live_patm = get_json("/v1/live/security/pod-automount-token-matrix", auth=True)
    live_pvbm = get_json("/v1/live/storage/pvc-volume-binding-modes", auth=True)
    live_ptbn = get_json("/v1/live/observability/prom-targets-by-namespace", auth=True)
    live_hntr = get_json("/v1/live/host/network-tcp-retransmits-rate", auth=True)
    live_pppm = get_json("/v1/live/workloads/pod-pull-policy-matrix", auth=True)
    live_phpm = get_json("/v1/live/security/pod-host-ports-matrix", auth=True)
    live_sctm = get_json("/v1/live/network/service-clusterip-types-matrix", auth=True)
    live_ptst = get_json("/v1/live/observability/prom-targets-scrape-samples-top", auth=True)
    live_hmsc = get_json("/v1/live/host/memory-swap-and-committed-watch", auth=True)
    live_sl700 = get_json("/v1/live/platform/seal-loop-700", auth=True)
    live_pecw = get_json("/v1/live/workloads/pod-ephemeral-containers-watch", auth=True)
    live_ppmx = get_json("/v1/live/security/pod-privileged-matrix", auth=True)
    live_lhrm = get_json("/v1/live/storage/longhorn-volume-robustness-matrix", auth=True)
    live_amnr = get_json("/v1/live/observability/prom-alertmanager-notifications-rate", auth=True)
    live_ptlp = get_json("/v1/live/workloads/pod-termination-log-paths", auth=True)
    live_pssa = get_json("/v1/live/security/pod-selinux-and-sysctls-audit", auth=True)
    live_enrw = get_json("/v1/live/network/endpoints-notready-watch", auth=True)
    live_ptss = get_json("/v1/live/observability/prom-targets-scrape-series-added", auth=True)
    live_hdal = get_json("/v1/live/host/disk-await-latency-top", auth=True)
    live_sm650 = get_json("/v1/live/platform/seal-650-mcp", auth=True)
    live_pvel = get_json("/v1/live/workloads/pod-volume-emptydir-limits", auth=True)
    live_psum = get_json("/v1/live/security/pod-serviceaccount-usage-matrix", auth=True)
    live_itcn = get_json("/v1/live/network/ingress-tls-certs-count-by-ns", auth=True)
    live_ptpr = get_json("/v1/live/observability/prom-targets-post-relabel-top", auth=True)
    live_pspm2 = get_json("/v1/live/workloads/pod-startup-probe-matrix", auth=True)
    live_phpi = get_json("/v1/live/security/pod-host-pid-ipc-matrix", auth=True)
    live_pamm = get_json("/v1/live/storage/pvc-access-modes-matrix", auth=True)
    live_ptrd = get_json("/v1/live/observability/prom-targets-scrape-relabel-drops", auth=True)
    live_hnmb = get_json("/v1/live/host/network-interface-rx-tx-mbps", auth=True)
    live_s850 = get_json("/v1/live/platform/seal-850", auth=True)
    live_ptgp = get_json("/v1/live/workloads/pod-termination-grace-period-audit", auth=True)
    live_phnm = get_json("/v1/live/security/pod-host-network-matrix", auth=True)
    live_pvmm = get_json("/v1/live/storage/pvc-volume-mode-matrix", auth=True)
    live_hcsp = get_json("/v1/live/host/cpu-context-switches-and-procs", auth=True)
    live_pdpm = get_json("/v1/live/workloads/pod-dns-policy-matrix", auth=True)
    live_paam = get_json("/v1/live/security/pod-apparmor-profile-matrix", auth=True)
    live_sppm = get_json("/v1/live/network/service-port-protocols-matrix", auth=True)
    live_ptsd = get_json("/v1/live/observability/prom-targets-scrape-duration-top", auth=True)
    live_hnss = get_json("/v1/live/host/network-socket-states-summary", auth=True)
    live_ptcm = get_json("/v1/live/workloads/pod-tolerations-coverage-matrix", auth=True)
    live_phrm = get_json("/v1/live/security/pod-hostpath-readonly-matrix", auth=True)
    live_ppas = get_json("/v1/live/storage/pvc-phase-and-age-summary", auth=True)
    live_ptur = get_json("/v1/live/observability/prom-targets-up-ratio-by-job", auth=True)
    live_hmbc = get_json("/v1/live/host/memory-buffers-and-cached-ratio", auth=True)
    live_pitl = get_json("/v1/live/workloads/pod-image-tag-latest-matrix", auth=True)
    live_piuu = get_json("/v1/live/security/pod-ipc-uts-userns-matrix", auth=True)
    live_seiw = get_json("/v1/live/network/service-external-ips-watch", auth=True)
    live_ptsp = get_json("/v1/live/observability/prom-targets-scrape-pool-targets", auth=True)
    live_hdub = get_json("/v1/live/host/disk-utilization-busy-pct-top", auth=True)
    live_pevc = get_json("/v1/live/workloads/pod-env-vars-count-top", auth=True)
    live_pcaw = get_json("/v1/live/security/pod-capabilities-add-watch", auth=True)
    live_pscr = get_json("/v1/live/storage/pvc-storageclass-reclaim-watch", auth=True)
    live_ptsi = get_json("/v1/live/observability/prom-targets-scrape-interval-audit", auth=True)
    live_hcss = get_json("/v1/live/host/cpu-softirq-and-steal-watch", auth=True)
    live_ptmp = get_json("/v1/live/workloads/pod-termination-message-policy-audit", auth=True)
    live_ppmp = get_json("/v1/live/security/pod-proc-mount-and-masked-paths", auth=True)
    live_iasm = get_json("/v1/live/network/ingress-annotations-security-matrix", auth=True)
    live_pthc = get_json("/v1/live/observability/prom-tsdb-head-series-and-chunks", auth=True)
    live_hned = get_json("/v1/live/host/network-interface-errors-and-drops", auth=True)
    live_sl750 = get_json("/v1/live/platform/seal-loop-750", auth=True)
    live_pwda = get_json("/v1/live/workloads/pod-working-dir-and-args-audit", auth=True)
    live_pruz = get_json("/v1/live/security/pod-runas-user-zero-watch", auth=True)
    live_lrhr = get_json("/v1/live/storage/longhorn-replica-health-ratio", auth=True)
    live_hfip = get_json("/v1/live/host/filesystem-inode-pressure-top", auth=True)
    live_prrm = get_json("/v1/live/workloads/pod-resource-requests-ratio-matrix", auth=True)
    live_phaa = get_json("/v1/live/security/pod-host-aliases-audit", auth=True)
    live_shcm = get_json("/v1/live/network/service-headless-vs-clusterip-matrix", auth=True)
    live_ptst = get_json("/v1/live/observability/prom-targets-scrape-timeout-pct", auth=True)
    live_hmas = get_json("/v1/live/host/memory-anon-and-shmem-watch", auth=True)
    live_sm700 = get_json("/v1/live/platform/seal-700-mcp", auth=True)
    live_pird = get_json("/v1/live/workloads/pod-image-registry-domains", auth=True)
    live_prsm = get_json("/v1/live/security/pod-readonly-secret-mounts", auth=True)
    live_pcbh = get_json("/v1/live/storage/pvc-capacity-buckets-histogram", auth=True)
    live_pter = get_json("/v1/live/observability/prom-targets-scrape-errors-rate", auth=True)
    live_pslt = get_json("/v1/live/workloads/pod-startup-and-liveness-thresholds", auth=True)
    live_phre = get_json("/v1/live/security/pod-hostpath-root-exposure", auth=True)
    live_ibpt = get_json("/v1/live/network/ingress-backend-port-types", auth=True)
    live_ptss2 = get_json("/v1/live/observability/prom-targets-scrape-staleness-watch", auth=True)
    live_hdwt = get_json("/v1/live/host/disk-read-write-throughput-mbs", auth=True)
    live_s900 = get_json("/v1/live/platform/seal-900", auth=True)
    live_pcch = get_json("/v1/live/workloads/pod-container-count-histogram", auth=True)
    live_pfpm = get_json("/v1/live/security/pod-fsgroup-policy-matrix", auth=True)
    live_plah = get_json("/v1/live/storage/pvc-labels-and-annotations-hygiene", auth=True)
    live_hcla = get_json("/v1/live/host/cpu-load-average-per-core", auth=True)
    live_dmsu = get_json("/v1/live/workloads/deployment-max-surge-unavailable-audit", auth=True)
    live_prgf = get_json("/v1/live/security/pod-runas-group-and-fsgroup-audit", auth=True)
    live_sebr = get_json("/v1/live/network/service-endpoints-balance-ratio", auth=True)
    live_ptsj = get_json("/v1/live/observability/prom-targets-scrape-series-per-job", auth=True)
    live_htel = get_json("/v1/live/host/network-tcp-estab-and-listen-watch", auth=True)
    live_svct = get_json("/v1/live/workloads/statefulset-volume-claim-templates", auth=True)
    live_ppvs = get_json("/v1/live/security/pod-projected-volume-sources", auth=True)
    live_ihts = get_json("/v1/live/network/ingress-host-tls-san-coverage", auth=True)
    live_pslh = get_json("/v1/live/observability/prom-targets-scrape-sample-limit-headroom", auth=True)
    live_hmsr = get_json("/v1/live/host/memory-slab-reclaimable-ratio", auth=True)
    live_dusa = get_json("/v1/live/workloads/daemonset-update-strategy-audit", auth=True)
    live_pvts = get_json("/v1/live/security/pod-volume-types-security-audit", auth=True)
    live_npsc = get_json("/v1/live/network/networkpolicy-pod-selector-coverage", auth=True)
    live_ptjh = get_json("/v1/live/observability/prom-targets-by-scrape-job-health", auth=True)
    live_huir = get_json("/v1/live/host/network-udp-and-icmp-rate", auth=True)
    live_cjsa = get_json("/v1/live/workloads/cronjob-schedule-and-suspend-audit", auth=True)
    live_phns = get_json("/v1/live/security/pod-host-ipc-pid-net-summary", auth=True)
    live_putw = get_json("/v1/live/storage/pvc-unbound-and-terminating-watch", auth=True)
    live_ptbm = get_json("/v1/live/observability/prom-targets-scrape-body-and-meta", auth=True)
    live_hceb = get_json("/v1/live/host/cpu-entropy-and-boot-uptime", auth=True)
    live_pips = get_json("/v1/live/workloads/pod-image-pull-secrets-coverage", auth=True)
    live_prcm = get_json("/v1/live/security/pod-readonly-configmap-mounts", auth=True)
    live_sitp = get_json("/v1/live/network/service-internal-traffic-policy", auth=True)
    live_pref = get_json("/v1/live/observability/prom-rule-eval-failures-watch", auth=True)
    live_hmhv = get_json("/v1/live/host/memory-hugepages-and-vmalloc-watch", auth=True)
    live_sl800 = get_json("/v1/live/platform/seal-loop-800", auth=True)
    live_prct = get_json("/v1/live/workloads/pod-restart-count-top", auth=True)
    live_phne = get_json("/v1/live/security/pod-host-pid-ipc-net-exemptions", auth=True)
    live_lvap = get_json("/v1/live/storage/longhorn-volume-actual-vs-provisioned", auth=True)
    live_hdqm = get_json("/v1/live/host/disk-queue-depth-and-merged-io", auth=True)
    live_pppa = get_json("/v1/live/workloads/pod-priority-and-preemption-audit", auth=True)
    live_psaa = get_json("/v1/live/security/pod-sysctls-allowlist-audit", auth=True)
    live_idbw = get_json("/v1/live/network/ingress-default-backend-watch", auth=True)
    live_ptun = get_json("/v1/live/observability/prom-targets-scrape-up-by-namespace", auth=True)
    live_hsps = get_json("/v1/live/host/network-softnet-processed-and-squeezed", auth=True)
    live_sm750 = get_json("/v1/live/platform/seal-750-mcp", auth=True)
    live_ptgl = get_json("/v1/live/workloads/pod-termination-grace-over-60s-list", auth=True)
    live_psul = get_json("/v1/live/security/pod-seccomp-unconfined-list", auth=True)
    live_psct = get_json("/v1/live/storage/pvc-storage-capacity-top", auth=True)
    live_ptdl = get_json("/v1/live/observability/prom-targets-scrape-up-by-job-down-list", auth=True)
    live_pohw = get_json("/v1/live/workloads/pod-oomkilled-history-watch", auth=True)
    live_pnem = get_json("/v1/live/security/pod-nonroot-effective-matrix", auth=True)
    live_ssat = get_json("/v1/live/network/service-session-affinity-timeout-audit", auth=True)
    live_pwct = get_json("/v1/live/observability/prom-tsdb-wal-corruptions-and-truncations", auth=True)
    live_hcit = get_json("/v1/live/host/cpu-irq-and-steal-top-cores", auth=True)
    live_s950 = get_json("/v1/live/platform/seal-950", auth=True)
    live_ptlf = get_json("/v1/live/workloads/pod-termination-log-fallback-list", auth=True)
    live_psea = get_json("/v1/live/security/pod-seccomp-explicit-audit", auth=True)
    live_pbvm = get_json("/v1/live/storage/pvc-bound-volume-modes-summary", auth=True)
    live_hctr = get_json("/v1/live/host/network-conntrack-ratio-watch", auth=True)
    live_pefw = get_json("/v1/live/workloads/pod-evicted-and-failed-watch", auth=True)
    live_pipb = get_json("/v1/live/workloads/pod-image-pull-backoff-watch", auth=True)
    live_npng = get_json("/v1/live/network/networkpolicy-namespace-gaps-list", auth=True)
    live_pams = get_json("/v1/live/observability/prom-alertmanager-silences-summary", auth=True)
    live_hctt = get_json("/v1/live/host/cpu-thermal-and-throttle-watch", auth=True)
    live_dprw = get_json("/v1/live/workloads/deployment-paused-rollouts-watch", auth=True)
    live_pcda = get_json("/v1/live/security/pod-capabilities-drop-all-audit", auth=True)
    live_slbw = get_json("/v1/live/network/service-loadbalancer-ingress-watch", auth=True)
    live_ptcs = get_json("/v1/live/observability/prom-tsdb-compactions-summary", auth=True)
    live_hmpf = get_json("/v1/live/host/memory-page-faults-rate-watch", auth=True)
    live_sopa = get_json("/v1/live/workloads/statefulset-ordered-vs-parallel-audit", auth=True)
    live_pate = get_json("/v1/live/security/pod-automount-token-explicit-audit", auth=True)
    live_itsp = get_json("/v1/live/network/ingress-tls-secret-presence-audit", auth=True)
    live_prgm = get_json("/v1/live/observability/prom-rule-group-missed-iterations", auth=True)
    live_hmkp = get_json("/v1/live/host/memory-kernel-pagetables-overhead", auth=True)
    live_cjcp = get_json("/v1/live/workloads/cronjob-concurrency-policy-audit", auth=True)
    live_prpc = get_json("/v1/live/workloads/pod-readiness-probe-coverage-audit", auth=True)
    live_pamb = get_json("/v1/live/storage/pvc-access-modes-breakdown-audit", auth=True)
    live_phhs = get_json("/v1/live/observability/prom-http-requests-handler-summary", auth=True)
    live_hpnt = get_json("/v1/live/host/network-physical-nic-throughput", auth=True)
    live_plpc = get_json("/v1/live/workloads/pod-liveness-probe-coverage-audit", auth=True)
    live_ppcw = get_json("/v1/live/security/pod-privileged-containers-watch", auth=True)
    live_sepm = get_json("/v1/live/network/service-endpoint-port-mismatch-watch", auth=True)
    live_pthg = get_json("/v1/live/observability/prom-tsdb-head-series-growth-watch", auth=True)
    live_hcsr = get_json("/v1/live/host/cpu-context-switch-rate-watch", auth=True)
    live_sl850 = get_json("/v1/live/platform/seal-loop-850", auth=True)
    live_dstc = get_json("/v1/live/workloads/daemonset-tolerations-coverage-audit", auth=True)
    live_phpm = get_json("/v1/live/security/pod-hostpath-mount-paths-audit", auth=True)
    live_ppca = get_json("/v1/live/storage/pvc-pending-claims-age-watch", auth=True)
    live_htwo = get_json("/v1/live/host/network-tcp-tw-and-orphan-watch", auth=True)
    live_pspc = get_json("/v1/live/workloads/pod-startup-probe-coverage-audit", auth=True)
    live_prre = get_json("/v1/live/security/pod-readonly-rootfs-explicit-audit", auth=True)
    live_scna = get_json("/v1/live/network/service-clusterip-none-audit", auth=True)
    live_pant = get_json("/v1/live/observability/prom-alertmanager-notifications-total", auth=True)
    live_hdtw = get_json("/v1/live/host/disk-io-time-weighted-watch", auth=True)
    live_sm800 = get_json("/v1/live/platform/seal-800-mcp", auth=True)
    live_pces = get_json("/v1/live/workloads/pod-container-envfrom-sources-audit", auth=True)
    live_phne2 = get_json("/v1/live/security/pod-hostnetwork-exemptions-list", auth=True)
    live_prpd = get_json("/v1/live/storage/pvc-reclaim-policy-distribution", auth=True)
    live_hcir = get_json("/v1/live/host/cpu-iowait-ratio-watch", auth=True)
    live_dmrs = get_json("/v1/live/workloads/deployment-min-ready-seconds-audit", auth=True)
    live_psga = get_json("/v1/live/security/pod-supplemental-groups-audit", auth=True)
    live_iptd = get_json("/v1/live/network/ingress-path-type-distribution", auth=True)
    live_psdp = get_json("/v1/live/observability/prom-scrape-duration-p95-watch", auth=True)
    live_hmar = get_json("/v1/live/host/memory-available-ratio-watch", auth=True)
    live_s1000 = get_json("/v1/live/platform/seal-1000", auth=True)
    live_pqcb = get_json("/v1/live/workloads/pod-qos-class-breakdown-audit", auth=True)
    live_pici = get_json("/v1/live/workloads/pod-init-container-images-audit", auth=True)
    live_pmvu = get_json("/v1/live/storage/pvc-mounted-vs-unmounted-audit", auth=True)
    live_pthc = get_json("/v1/live/observability/prom-tsdb-head-chunks-ratio", auth=True)
    live_pvsu = get_json("/v1/live/workloads/pod-volume-subpath-usage-audit", auth=True)
    live_pidt = get_json("/v1/live/security/pod-image-digest-vs-tag-audit", auth=True)
    live_nper = get_json("/v1/live/network/networkpolicy-egress-rules-audit", auth=True)
    live_psdc = get_json("/v1/live/observability/prom-sd-discovered-targets-by-config", auth=True)
    live_hfdh = get_json("/v1/live/host/filefd-headroom-watch", auth=True)
    live_pclh = get_json("/v1/live/workloads/pod-container-lifecycle-hooks-list", auth=True)
    live_prnl = get_json("/v1/live/security/pod-runas-nonroot-explicit-list", auth=True)
    live_psda = get_json("/v1/live/storage/pvc-storageclass-default-audit", auth=True)
    live_peqc = get_json("/v1/live/observability/prom-engine-queries-concurrency", auth=True)
    live_harn = get_json("/v1/live/host/network-arp-and-neigh-watch", auth=True)
    live_pevf = get_json("/v1/live/workloads/pod-env-valuefrom-fieldref-audit", auth=True)
    live_pape = get_json("/v1/live/security/pod-allow-priv-escalation-list", auth=True)
    live_sena = get_json("/v1/live/network/service-external-name-audit", auth=True)
    live_peql = get_json("/v1/live/observability/prom-engine-query-log-status", auth=True)
    live_hdrw = get_json("/v1/live/host/disk-reads-writes-completed-watch", auth=True)
    live_pcia = get_json("/v1/live/workloads/pod-container-imagepull-always-list", auth=True)
    live_pedm = get_json("/v1/live/security/pod-empty-dir-memory-medium-watch", auth=True)
    live_idhw = get_json("/v1/live/network/ingress-duplicate-hosts-watch", auth=True)
    live_ptbl = get_json("/v1/live/observability/prom-tsdb-blocks-loaded-summary", auth=True)
    live_hlvc = get_json("/v1/live/host/cpu-load-vs-cores-watch", auth=True)
    live_ptgz = get_json("/v1/live/workloads/pod-termination-grace-zero-list", auth=True)
    live_prge = get_json("/v1/live/security/pod-runas-group-explicit-list", auth=True)
    live_pbws = get_json("/v1/live/storage/pvc-bound-without-storageclass-watch", auth=True)
    live_ptst = get_json("/v1/live/observability/prom-tsdb-symbol-table-watch", auth=True)
    live_hier = get_json("/v1/live/host/network-icmp-errors-rate-watch", auth=True)

    with urlopen(Request(base + "/console/"), timeout=15) as resp:
        csp = resp.headers.get("Content-Security-Policy", "")
        raw = resp.read(8 * 1024 * 1024 + 1)
        assert len(raw) <= 8 * 1024 * 1024, "console index.html exceeded 8 MiB"
        html = raw.decode("utf-8")
        assert "default-src 'self'" in csp, f"Missing strict CSP: {csp!r}"
        assert "https://" not in html, "Unexpected external HTTPS URL in console index.html"

    with urlopen(Request(base + "/console/console.css"), timeout=15) as resp:
        raw = resp.read(8 * 1024 * 1024 + 1)
        assert len(raw) <= 8 * 1024 * 1024, "console.css exceeded 8 MiB"
        css = raw.decode("utf-8")
        assert len(css) > 1000, "Unexpectedly empty console.css"

    with urlopen(Request(base + "/console/console.js"), timeout=15) as resp:
        raw = resp.read(8 * 1024 * 1024 + 1)
        assert len(raw) <= 8 * 1024 * 1024, "console.js exceeded 8 MiB"
        js = raw.decode("utf-8")
        assert "innerHTML" not in js, "Forbidden innerHTML found in console.js"

    checks = {
        "health_ok": health.get("status") == "ok",
        "openapi_paths": len(openapi.get("paths") or {}),
        "help_articles": int(docs.get("total") or 0),
        "addons_count": len(addons.get("addons") or []),
        "marketplace_apps": int(mkt.get("count") or 0),
        "ai_models": len(ai.get("models") or []),
        "runtimes_count": len(runtimes.get("runtimes") or {}),
        "live_prometheus_compliance": bool(comp_live.get("available")),
        "oscal_has_ssp": "system-security-plan" in oscal_pack,
        "vanta_controls": int(vanta.get("total_controls") or 0),
        "live_prometheus_observability": bool(obs.get("available")),
        "argocd_apps": len(obs.get("argocd_apps") or []),
        "live_backends_healthy": int(live_status.get("healthyBackends") or 0),
        "live_backends_configured": int(live_status.get("configuredBackends") or 0),
        "live_triage_score": int(live_triage.get("healthScore") or 0),
        "live_apps_360": len(live_apps.get("applications") or []),
        "live_env_families": len(live_matrix.get("families") or []),
        "live_dr_score": int(live_dr.get("drScore") or 0),
        "live_topology_nodes": int((live_topo.get("summary") or {}).get("nodesTotal") or 0),
        "live_preflight_passed": int(live_preflight.get("passedCount") or 0),
        "live_preflight_total": int(live_preflight.get("totalChecks") or 0),
        "live_audit_pack_sha": str(live_audit_pack.get("integritySha256") or "")[:12],
        "live_iam_active_sessions": int((live_iam_sess.get("summary") or {}).get("activeSessionsTotal") or 0),
        "live_drain_verdict": str(live_drain.get("verdict") or ""),
        "live_cm_families": int((live_cm_diff.get("summary") or {}).get("familiesTotal") or 0),
        "live_alert_rules": int((live_rules.get("summary") or {}).get("rulesTotal") or 0),
        "live_throttling_containers": int((live_throttling.get("summary") or {}).get("containersObserved") or 0),
        "live_dora_tier": str(live_dora.get("overallTier") or ""),
        "live_api_requests": int(live_api_m.get("requestsTotal") or 0),
        "live_cronjobs_total": int((live_cj_h.get("summary") or {}).get("total") or 0),
        "live_longhorn_volumes": int((live_st_h.get("summary") or {}).get("total") or 0),
        "live_netpol_ingress_pct": float((live_np_a.get("summary") or {}).get("ingressCoveragePct") or 0.0),
        "live_postmortem_events": int((live_pm.get("summary") or {}).get("eventsTotal") or 0),
        "live_mesh_health_pct": float((live_sa.get("summary") or {}).get("meshHealthScorePct") or 0.0),
        "live_forecast_dims": int((live_fc.get("summary") or {}).get("dimensionsTotal") or 0),
        "live_es_synced": int((live_es_a.get("summary") or {}).get("synced") or 0),
        "live_sovereignty_grade": str(live_sov.get("grade") or ""),
        "live_sovereignty_score": float(live_sov.get("overallScore") or 0.0),
        "live_pod_max_age_days": float((live_age.get("summary") or {}).get("maxAgeDays") or 0.0),
        "live_quotas_max_pct": float((live_qa.get("summary") or {}).get("maxUtilizationPct") or 0.0),
        "live_weekly_digest_deploys": int((live_wd.get("metrics") or {}).get("deployments7d") or 0),
        "live_cluster_mem_eff_pct": (live_eff.get("summary") or {}).get("clusterMemEfficiencyPct"),
        "live_health_matrix_op": int(live_hm.get("operationalCount") or 0),
        "live_health_matrix_total": int(live_hm.get("totalComponents") or 0),
        "live_runbooks_count": len(live_rb.get("playbooks") or []),
        "live_capabilities_role": str(live_caps.get("role") or ""),
        "live_events_warnings": int((live_evs.get("summary") or {}).get("warningTotal") or 0),
        "live_stuck_pods": int((live_stuck.get("summary") or {}).get("stuckTotal") or 0),
        "live_prom_head_series": int((live_card.get("headStats") or {}).get("numSeries") or 0),
        "live_argocd_fleet_sync_pct": float((live_drift.get("summary") or {}).get("fleetSyncPct") or 0.0),
        "live_probes_avg_score": float((live_probes.get("summary") or {}).get("avgReliabilityScore") or 0.0),
        "live_alerts_flapping_7d": int((live_noise.get("summary") or {}).get("flappingCount") or 0),
        "live_backup_coverage_pct": float((live_bk_aud.get("summary") or {}).get("backupCoveragePct") or 0.0),
        "live_sa_hygiene_score": float((live_sa_aud.get("summary") or {}).get("hygieneScore") or 0.0),
        "live_image_policy_score": float((live_img_pol.get("summary") or {}).get("policyScore") or 0.0),
        "live_routing_posture_score": float((live_rt_aud.get("summary") or {}).get("postureScore") or 0.0),
        "live_datastores_saturation": str(live_ds_sat.get("overallStatus") or ""),
        "live_rollouts_ready_pct": float((live_ro_aud.get("summary") or {}).get("readyPct") or 0.0),
        "live_security_posture_grade": str(live_sec_p.get("grade") or ""),
        "live_finops_waste_eur": float((live_waste.get("summary") or {}).get("estMonthlyHyperscalerSavingsEur") or 0.0),
        "live_limits_gov_score": float((live_lim.get("summary") or {}).get("governanceScore") or 0.0),
        "live_dr_report_sha": str(live_drr.get("integritySha256") or "")[:12],
        "live_ci_pass_rate_pct": float((live_cif.get("summary") or {}).get("overallSuccessRatePct") or 0.0),
        "live_blast_radius_tier": str(live_br.get("blastTier") or ""),
        "live_host_security_score": int(live_hsec.get("score") or 0),
        "live_handover_sha": str(live_ho.get("integritySha256") or "")[:12],
        "live_pdb_coverage_pct": float((live_pdb.get("summary") or {}).get("pdbCoveragePct") or 0.0),
        "live_largest_cm_kib": float((live_cma.get("summary") or {}).get("largestSizeKiB") or 0.0),
        "live_audit_events_analyzed": int((live_asum.get("summary") or {}).get("eventsAnalyzed") or 0),
        "live_ephemeral_top_mib": float((live_eph.get("summary") or {}).get("topPodMiB") or 0.0),
        "live_slow_services_count": int((live_slow.get("summary") or {}).get("servicesObserved") or 0),
        "live_namespaces_active": int((live_ns_sum.get("summary") or {}).get("namespacesActive") or 0),
        "live_gitlab_tagged_projects": int((live_gl_rel.get("summary") or {}).get("taggedProjects") or 0),
        "live_notif_channels_op": int((live_notif.get("summary") or {}).get("operationalCount") or 0),
        "live_boot_p95_sec": float((live_boot.get("summary") or {}).get("p95BootSeconds") or 0.0),
        "live_rules_max_eval_ms": float((live_rperf.get("summary") or {}).get("maxEvalMs") or 0.0),
        "live_tls_conflicts": int((live_tlsa.get("summary") or {}).get("hostPathConflicts") or 0),
        "live_apps_parity_fams": int((live_par.get("summary") or {}).get("familiesTotal") or 0),
        "live_platform_grade": str(live_ps.get("grade") or ""),
        "live_unique_warning_events": int((live_wev.get("summary") or {}).get("uniqueWarnings") or 0),
        "live_net_drops_24h": int((live_nd.get("summary") or {}).get("totalDrops24h") or 0),
        "live_storage_iops": float((live_si.get("summary") or {}).get("totalIops") or 0.0),
        "live_rotation_items": int((live_rc.get("summary") or {}).get("itemsTotal") or 0),
        "live_memory_leak_suspects": int((live_ml.get("summary") or {}).get("suspectsCount") or 0),
        "live_headroom_tight": int((live_hr.get("summary") or {}).get("tightOver80Pct") or 0),
        "live_prom_jobs_samples": int((live_pj.get("summary") or {}).get("totalSamplesPerScrape") or 0),
        "live_cronjob_overlaps": int((live_cs.get("summary") or {}).get("overlappingSchedules") or 0),
        "live_exit_readiness_pct": float((live_ex.get("summary") or {}).get("readinessPct") or 0.0),
        "live_privilege_score": float((live_priv.get("summary") or {}).get("privilegeScore") or 0.0),
        "live_golden_signals_ok": bool(live_gs.get("available")),
        "live_cpu_limit_risk": int((live_cpul.get("summary") or {}).get("throttlingRiskCount") or 0),
        "live_apiserver_rps": float((live_apis.get("summary") or {}).get("totalRps5m") or 0.0),
        "live_tls_compliance_pct": float((live_tlsc.get("summary") or {}).get("compliancePct") or 0.0),
        "live_annual_savings_eur": float((live_fsav.get("summary") or {}).get("annualSavingsEur") or 0.0),
        "live_crashing_1h": int((live_cr.get("summary") or {}).get("activeCrashing1h") or 0),
        "live_pvc_forecast_cnt": int((live_sf.get("summary") or {}).get("pvcsAnalyzed") or 0),
        "live_argocd_deploys_7d": int((live_av.get("summary") or {}).get("deploys7d") or 0),
        "live_runtime_stacks": int((live_rtb.get("summary") or {}).get("stacksCount") or 0),
        "live_edge_sli_24h_pct": float((live_rsli.get("summary") or {}).get("globalSliPct") or 0.0),
        "live_readiness_overall": str(live_rsum.get("overallStatus") or ""),
        "live_longhorn_recurring_jobs": int((live_lrj.get("summary") or {}).get("totalJobs") or 0),
        "live_pod_volume_mounts": int((live_mnt.get("summary") or {}).get("totalMounts") or 0),
        "live_probe_history_samples": int((live_ph.get("summary") or {}).get("samples") or 0),
        "live_changes_24h": int((live_chg.get("summary") or {}).get("totalChanges") or 0),
        "live_density_namespaces": int((live_den.get("summary") or {}).get("namespacesCount") or 0),
        "live_termination_findings": int((live_trm.get("summary") or {}).get("findingsTotal") or 0),
        "live_routing_integrity_pct": float((live_orp.get("summary") or {}).get("routingIntegrityPct") or 0.0),
        "live_host_kernel_status": str(live_krn.get("status") or ""),
        "live_exec_digest_grade": str(live_exd.get("grade") or ""),
        "live_vault_es_paths": int((live_vem.get("summary") or {}).get("uniqueVaultPaths") or 0),
        "live_storage_classes": int((live_sc.get("summary") or {}).get("storageClassesTotal") or 0),
        "live_gitlab_branches": int((live_gb.get("summary") or {}).get("totalBranches") or 0),
        "live_am_receivers": int((live_ar.get("summary") or {}).get("receiversCount") or 0),
        "live_image_registries": int((live_reg.get("summary") or {}).get("registriesCount") or 0),
        "live_prom_pending_alerts": int((live_pal.get("summary") or {}).get("pendingCount") or 0),
        "live_routing_5xx_6h": int((live_rerr.get("summary") or {}).get("total5xx6h") or 0),
        "live_unready_pods": int((live_unr.get("summary") or {}).get("unreadyPodsCount") or 0),
        "live_longhorn_thin_pct": float((live_lhr.get("summary") or {}).get("thinUsagePct") or 0.0),
        "live_self_check_status": str(live_sck.get("status") or ""),
        "live_iam_mfa_pct": float((live_irp.get("posture") or {}).get("mfaCoveragePct") or 0.0),
        "live_quotas_headroom_cnt": int((live_qh.get("summary") or {}).get("quotasCount") or 0),
        "live_cis_caps_score": float((live_lc.get("summary") or {}).get("avgCisScore") or 0.0),
        "live_backup_stored_gib": float((live_bf.get("summary") or {}).get("totalStoredGiB") or 0.0),
        "live_prom_targets_down": int((live_pth.get("summary") or {}).get("downCount") or 0),
        "live_inventory_sha": str(live_inv.get("integritySha256") or "")[:12],
        "live_cis515_sa_pct": float((live_wsa.get("summary") or {}).get("cis515CompliancePct") or 0.0),
        "live_tsdb_status": str(live_tsdb.get("status") or ""),
        "live_net_cluster_mibs": float((live_nt.get("summary") or {}).get("totalClusterMiBs") or 0.0),
        "live_weekly_ops_sha": str(live_wo.get("integritySha256") or "")[:12],
        "live_events_timeline_cnt": int((live_evt.get("summary") or {}).get("totalMatched") or 0),
        "live_image_pull_findings": int((live_ima.get("summary") or {}).get("findingsCount") or 0),
        "live_prom_samples_per_sec": (live_ping.get("metrics") or {}).get("samplesPerSec"),
        "live_svc_zero_bypass": bool((live_svp.get("summary") or {}).get("zeroExternalBypass")),
        "live_backends_avg_rtt_ms": (live_lat.get("summary") or {}).get("avgRttMs"),
        "live_dns_pods_audited": int((live_dna.get("summary") or {}).get("podsAudited") or 0),
        "live_cm_unused_cnt": int((live_cmu.get("summary") or {}).get("unusedCount") or 0),
        "live_host_pagecache_gib": (live_hmb.get("memory") or {}).get("pageCacheGiB"),
        "live_argocd_gov_score": float((live_agv.get("summary") or {}).get("avgGovernanceScore") or 0.0),
        "live_capabilities_domains": int((live_capd.get("summary") or {}).get("domainsCount") or 0),
        "live_pss_app_restricted_pct": float((live_pss.get("summary") or {}).get("appNamespacesRestrictedPct") or 0.0),
        "live_silences_active": int((live_sil.get("summary") or {}).get("activeCount") or 0),
        "live_deploy_recreate_cnt": int((live_stg.get("summary") or {}).get("recreateCount") or 0),
        "live_cronjob_max_dur_s": float((live_cjd.get("summary") or {}).get("maxDurationSeconds") or 0.0),
        "live_slo_budget_rem_min": float((live_sls.get("summary") or {}).get("remainingMonthlyBudgetMin") or 0.0),
        "live_workload_stability_avg": float((live_wls.get("summary") or {}).get("avgStabilityScore") or 0.0),
        "live_host_max_inode_pct": float((live_hfs.get("summary") or {}).get("maxInodeUsedPct") or 0.0),
        "live_cert_issuers_cnt": int((live_cis.get("summary") or {}).get("issuersCount") or 0),
        "live_alert_domains_cnt": int((live_acv.get("summary") or {}).get("domainsCovered") or 0),
        "live_obs_coverage_pct": float((live_ocv.get("summary") or {}).get("coveragePct") or 0.0),
        "live_init_containers_cnt": int((live_inc.get("summary") or {}).get("initContainersTotal") or 0),
        "live_host_nics_mbps": float((live_hnc.get("summary") or {}).get("totalThroughputMbps") or 0.0),
        "live_gitops_coverage_pct": float((live_unm.get("summary") or {}).get("gitopsCoveragePct") or 0.0),
        "live_vault_engine_status": str(live_vmnt.get("status") or ""),
        "live_sidecar_pods_cnt": int((live_scov.get("summary") or {}).get("multiContainerPods") or 0),
        "live_scrape_annotations_cnt": int((live_sap.get("summary") or {}).get("annotatedTargetsTotal") or 0),
        "live_cluster_mem_req_pct": float((live_ovc.get("overcommit") or {}).get("memRequestPct") or 0.0),
        "live_prestop_cov_pct": float((live_shd.get("summary") or {}).get("preStopCoveragePct") or 0.0),
        "live_gitlab_public_leaks": int((live_glh.get("summary") or {}).get("publicExposureCount") or 0),
        "live_platform_cert_sha": str(live_pcrt.get("integritySha256") or "")[:12],
        "live_nodes_ready_detail": int((live_ndt.get("summary") or {}).get("nodesReady") or 0),
        "live_images_immutable_pct": float((live_imt.get("summary") or {}).get("immutablePct") or 0.0),
        "live_alerts_delivery_pct": float((live_adl.get("summary") or {}).get("deliverySuccessPct") or 0.0),
        "live_ha_posture_avg": float((live_hap.get("summary") or {}).get("avgHaScore") or 0.0),
        "live_emptydir_bounded_pct": float((live_eda.get("summary") or {}).get("boundedPct") or 0.0),
        "live_traefik_429_24h": int((live_rlr.get("summary") or {}).get("total429_24h") or 0),
        "live_env_secret_leaks": int((live_ehg.get("summary") or {}).get("suspiciousLiteralCount") or 0),
        "live_prom_churn_1h": int((live_pch.get("churn") or {}).get("seriesCreated1h") or 0),
        "live_ntp_sync_status": str(live_hts.get("status") or ""),
        "live_exec_pulse_status": str(live_exp.get("status") or ""),
        "live_hostports_cnt": int((live_cpr.get("summary") or {}).get("hostPortCount") or 0),
        "live_labels_app_pct": float((live_wlb.get("summary") or {}).get("appLabeledPct") or 0.0),
        "live_host_cpu_busy_pct": float((live_hcb.get("summary") or {}).get("busyPct") or 0.0),
        "live_high_burst_cnt": int((live_brt.get("summary") or {}).get("highBurstOver4xCount") or 0),
        "live_audit_events_30d": int((live_avel.get("summary") or {}).get("events30d") or 0),
        "live_pdb_drain_blockers": int((live_pdbsafe.get("summary") or {}).get("drainBlockersCount") or 0),
        "live_storage_attached": int((live_att.get("summary") or {}).get("attachedCount") or 0),
        "live_prom_rule_max_ms": float((live_prl.get("summary") or {}).get("maxDurationMs") or 0.0),
        "live_tls_coverage_pct": float((live_tlsp.get("summary") or {}).get("tlsCoveragePct") or 0.0),
        "live_restarts_24h": int((live_rv.get("summary") or {}).get("totalRestarts24h") or 0),
        "live_coredns_qps": float((live_cdh.get("summary") or {}).get("qps") or 0.0),
        "live_cron_collisions": int((live_cjc.get("summary") or {}).get("collisionBuckets") or 0),
        "live_ro_rootfs_pct": float((live_rfs.get("summary") or {}).get("readOnlyRootfsPct") or 0.0),
        "live_disk_peak_util_pct": float((live_dio.get("summary") or {}).get("peakIoUtilPct") or 0.0),
        "live_startup_probe_pct": float((live_stp.get("summary") or {}).get("startupProbePct") or 0.0),
        "live_spread_cov_pct": float((live_tsc.get("summary") or {}).get("spreadCoveragePct") or 0.0),
        "live_alert_inhibit_rules": int((live_ami.get("summary") or {}).get("inhibitRulesCount") or 0),
        "live_ns_terminating": int((live_nsh.get("summary") or {}).get("terminatingCount") or 0),
        "live_host_tcp_estab": int((live_tcp.get("summary") or {}).get("established") or 0),
        "live_scorecard_grade": str((live_psc.get("summary") or {}).get("grade") or ""),
        "live_fully_bounded_pct": float((live_unb.get("summary") or {}).get("fullyBoundedPct") or 0.0),
        "live_lh_snapshots_total": int((live_snp.get("summary") or {}).get("snapshotsTotal") or 0),
        "live_ingress_conflicts": int((live_icf.get("summary") or {}).get("conflictsCount") or 0),
        "live_prom_max_scrape_ms": float((live_psl.get("summary") or {}).get("maxScrapeMs") or 0.0),
        "live_host_psi_mem_pct": float((live_hmp.get("summary") or {}).get("psiMemoryWaitingPct") or 0.0),
        "live_stale_rs_cnt": int((live_rsd.get("summary") or {}).get("staleZeroReplicaSets") or 0),
        "live_failed_jobs_cnt": int((live_jhy.get("summary") or {}).get("failedCount") or 0),
        "live_svc_zero_ready": int((live_ssl.get("summary") or {}).get("zeroReadyCount") or 0),
        "live_am_reload_ok": bool((live_amh.get("summary") or {}).get("configReloadOk")),
        "live_systemd_failed": int((live_sys.get("summary") or {}).get("failedUnitsCount") or 0),
        "live_priority_pct": float((live_pri.get("summary") or {}).get("prioritizedPct") or 0.0),
        "live_limitranges_cnt": int((live_lra.get("summary") or {}).get("limitRangesTotal") or 0),
        "live_es_sync_health_pct": float((live_esf.get("summary") or {}).get("syncHealthPct") or 0.0),
        "live_oom_peak_pct": float((live_oom.get("summary") or {}).get("peakMemLimitPct") or 0.0),
        "live_host_entropy_bits": int((live_hka.get("summary") or {}).get("entropyBits") or 0),
        "live_image_skew_cnt": int((live_isk.get("summary") or {}).get("skewedContainersCount") or 0),
        "live_pvc_pending_cnt": int((live_pvc.get("summary") or {}).get("pendingCount") or 0),
        "live_edge_p95_ms": (live_ela.get("summary") or {}).get("p95Ms"),
        "live_prom_unhealthy_rules": int((live_prh.get("summary") or {}).get("unhealthyRulesCount") or 0),
        "live_host_fd_used_pct": float((live_htf.get("summary") or {}).get("fdUsedPct") or 0.0),
        "live_top_pod_share_pct": float((live_nshr.get("summary") or {}).get("topPodMaxSharePct") or 0.0),
        "live_hostname_pins_cnt": int((live_spin.get("summary") or {}).get("hostnamePinnedCount") or 0),
        "live_prom_wal_corrupt": int((live_wal.get("summary") or {}).get("walCorruptions") or 0),
        "live_netpol_total": int((live_npm.get("summary") or {}).get("policiesTotal") or 0),
        "live_ci_running_cnt": int((live_gcq.get("summary") or {}).get("runningCount") or 0),
        "live_host_isolated_pct": float((live_hns.get("summary") or {}).get("fullyIsolatedPct") or 0.0),
        "live_evicted_pods_cnt": int((live_evc.get("summary") or {}).get("evictedPodsCount") or 0),
        "live_traefik_rps_5m": float((live_tep.get("summary") or {}).get("totalRps5m") or 0.0),
        "live_prom_degraded_jobs": int((live_pju.get("summary") or {}).get("degradedJobsCount") or 0),
        "live_softnet_drops_s": float((live_nst.get("summary") or {}).get("softnetDroppedPerSec") or 0.0),
        "live_pull_secrets_cnt": int((live_pls.get("summary") or {}).get("distinctPullSecrets") or 0),
        "live_daemonsets_degraded": int((live_dsa.get("summary") or {}).get("degradedCount") or 0),
        "live_statefulsets_unready": int((live_ssa.get("summary") or {}).get("unreadyCount") or 0),
        "live_prom_rss_mib": float((live_prt.get("summary") or {}).get("rssMiB") or 0.0),
        "live_host_ro_mounts_cnt": int((live_rom.get("summary") or {}).get("readonlyRemountsCount") or 0),
        "live_terminating_pods_cnt": int((live_tpd.get("summary") or {}).get("terminatingCount") or 0),
        "live_ingress_path_rules": int((live_ipr.get("summary") or {}).get("pathRulesTotal") or 0),
        "live_backup_rpo_pct": float((live_brp.get("summary") or {}).get("rpoCompliancePct") or 0.0),
        "live_prom_max_budget_pct": float((live_prg.get("summary") or {}).get("maxBudgetPct") or 0.0),
        "live_host_oom_kills_7d": int((live_oow.get("summary") or {}).get("kernelOomKills7d") or 0),
        "live_containers_waiting": int((live_cst.get("summary") or {}).get("waitingContainers") or 0),
        "live_argocd_synced_cnt": int((live_asp.get("summary") or {}).get("syncedCount") or 0),
        "live_svc_dual_stack": int((live_saf.get("summary") or {}).get("dualStackCount") or 0),
        "live_am_rss_mib": float((live_amr.get("summary") or {}).get("rssMiB") or 0.0),
        "live_host_cpu_mhz": float((live_hcf.get("summary") or {}).get("avgFreqMHz") or 0.0),
        "live_pull_error_events": int((live_ple.get("summary") or {}).get("failureEventsCount") or 0),
        "live_deploys_degraded": int((live_dph.get("summary") or {}).get("degradedCount") or 0),
        "live_lh_backups_completed": int((live_bki.get("summary") or {}).get("completedCount") or 0),
        "live_prom_5xx_24h": int((live_pqe.get("summary") or {}).get("http5xx24h") or 0),
        "live_host_clocksource": str((live_clk.get("summary") or {}).get("clocksource") or ""),
        "live_top20_cpu_cores": float((live_ccu.get("summary") or {}).get("top20TotalCores") or 0.0),
        "live_pod_net_errors_24h": int((live_pne.get("summary") or {}).get("totalErrors24h") or 0),
        "live_k3s_stored_objects": int((live_k3o.get("summary") or {}).get("storedObjectsTotal") or 0),
        "live_ns_topo_count": int((live_nst2.get("summary") or {}).get("namespacesTotal") or 0),
        "live_disk_peak_used_pct": float((live_hdh.get("summary") or {}).get("peakUsedPct") or 0.0),
        "live_top20_mem_gib": float((live_mmu.get("summary") or {}).get("top20TotalGiB") or 0.0),
        "live_csi_snapshots_cnt": int((live_vsn.get("summary") or {}).get("snapshotsTotal") or 0),
        "live_quota_peak_used_pct": float((live_qst.get("summary") or {}).get("peakUsedPct") or 0.0),
        "live_am_notify_failed_24h": int((live_anl.get("summary") or {}).get("failed24h") or 0),
        "live_manifest_sha": str(live_pmf.get("sha256") or "")[:12],
        "live_explicit_root_cnt": int((live_uid.get("summary") or {}).get("explicitRootUid0Count") or 0),
        "live_tight_probes_cnt": int((live_pto.get("summary") or {}).get("tight1sTimeoutCount") or 0),
        "live_lh_engine_consistent": bool((live_sev.get("summary") or {}).get("consistentEngineVersion")),
        "live_prom_top15_series": int((live_pmf2.get("summary") or {}).get("top15SeriesTotal") or 0),
        "live_conntrack_pct": float((live_hep.get("summary") or {}).get("conntrackUsedPct") or 0.0),
        "live_cache_friendly_pull_pct": float((live_pps.get("summary") or {}).get("cacheFriendlyPct") or 0.0),
        "live_wildcard_hosts_cnt": int((live_wch.get("summary") or {}).get("wildcardHostsCount") or 0),
        "live_prom_scrape_pools": int((live_psp.get("summary") or {}).get("poolsTotal") or 0),
        "live_host_commit_ratio_pct": float((live_hcr.get("summary") or {}).get("commitRatioPct") or 0.0),
        "live_seal_500_sha": str(live_s500.get("sha256") or "")[:12],
        "live_workqueue_depth": int((live_wq.get("summary") or {}).get("totalDepth") or 0),
        "live_seccomp_enforced_pct": float((live_scm.get("summary") or {}).get("enforcedPct") or 0.0),
        "live_cron_never_ok": int((live_cjf.get("summary") or {}).get("neverSucceededActiveCount") or 0),
        "live_edge_non5xx_24h_pct": float((live_rsm.get("summary") or {}).get("non5xxAvailabilityPct") or 0.0),
        "live_swap_used_pct": float((live_swa.get("summary") or {}).get("swapUsedPct") or 0.0),
        "live_ephem_limit_pct": float((live_epl.get("summary") or {}).get("ephemeralLimitPct") or 0.0),
        "live_sa_automount_disabled_pct": float((live_asa.get("summary") or {}).get("disabledPct") or 0.0),
        "live_rollout_recreate_cnt": int((live_rlp.get("summary") or {}).get("recreateCount") or 0),
        "live_silences_expiring_24h": int((live_slf.get("summary") or {}).get("expiringWithin24hCount") or 0),
        "live_host_softirq_pct": float((live_hir.get("summary") or {}).get("softirqCpuPct") or 0.0),
        "live_prestop_hooks_cnt": int((live_lch.get("summary") or {}).get("withPreStopCount") or 0),
        "live_host_aliases_cnt": int((live_hal.get("summary") or {}).get("withHostAliasesCount") or 0),
        "live_lh_encrypted_pct": float((live_vsc.get("summary") or {}).get("encryptedPct") or 0.0),
        "live_cpu_throttle_peak_pct": float((live_ctt.get("summary") or {}).get("peakThrottledPct") or 0.0),
        "live_disk_peak_await_ms": float((live_hdl.get("summary") or {}).get("peakAwaitMs") or 0.0),
        "live_hard_affinity_pods": int((live_naf.get("summary") or {}).get("hardRequiredCount") or 0),
        "live_ingress_mw_pct": float((live_ian.get("summary") or {}).get("middlewareCoveragePct") or 0.0),
        "live_pvc_expandable_pct": float((live_prr.get("summary") or {}).get("expandablePct") or 0.0),
        "live_mem_sat_peak_pct": float((live_mst.get("summary") or {}).get("peakLimitSaturationPct") or 0.0),
        "live_tcp_retrans_pct": float((live_hte.get("summary") or {}).get("retransRatioPct") or 0.0),
        "live_env_secret_refs": int((live_evs.get("summary") or {}).get("secretRefsTotal") or 0),
        "live_endpoints_ready_ips": int((live_eph.get("summary") or {}).get("readyAddressesTotal") or 0),
        "live_pvc_peak_used_pct": float((live_pvu.get("summary") or {}).get("peakUsedPct") or 0.0),
        "live_obs_mem_mib": float((live_omh.get("summary") or {}).get("totalObsMemoryMiB") or 0.0),
        "live_host_write_mibps": float((live_hiob.get("summary") or {}).get("totalWriteMiBps") or 0.0),
        "live_pull_cache_hit_pct": float((live_ipt.get("summary") or {}).get("cacheHitPct") or 0.0),
        "live_full5_hardened_pct": float((live_pcs.get("summary") or {}).get("full5HardenedPct") or 0.0),
        "live_lh_detached_orphans": int((live_pvr.get("summary") or {}).get("detachedOrphanCount") or 0),
        "live_prom_samples_total": int((live_scd.get("summary") or {}).get("totalSamplesScraped") or 0),
        "live_host_tcp_tw": int((live_htb.get("summary") or {}).get("tcpTimeWait") or 0),
        "live_qos_protected_pct": float((live_pqm.get("summary") or {}).get("protectedFromFirstEvictionPct") or 0.0),
        "live_probe_readiness_pct": float((live_pcm.get("summary") or {}).get("readinessPct") or 0.0),
        "live_ingress_tls_sec_pct": float((live_its.get("summary") or {}).get("tlsCoveredPct") or 0.0),
        "live_cpu_sat_peak_pct": float((live_cst.get("summary") or {}).get("peakLimitSaturationPct") or 0.0),
        "live_host_max_core_pct": float((live_clb.get("summary") or {}).get("maxCoreBusyPct") or 0.0),
        "live_oldest_pod_days": float((live_pag.get("summary") or {}).get("oldestPodDays") or 0.0),
        "live_unique_images_sbom": int((live_cii.get("summary") or {}).get("uniqueImagesTotal") or 0),
        "live_ingress_backends_pct": float((live_iba.get("summary") or {}).get("routeHealthPct") or 0.0),
        "live_finops_top_ns_pct": float((live_ncs.get("summary") or {}).get("topNamespaceSharePct") or 0.0),
        "live_host_psi_io_full_pct": float((live_hkp.get("summary") or {}).get("ioFullPct") or 0.0),
        "live_all4_resources_pct": float((live_crg.get("summary") or {}).get("all4CompletePct") or 0.0),
        "live_app_hostpath_cnt": int((live_hpv.get("summary") or {}).get("appNamespaceHostPathCount") or 0),
        "live_svc_unnamed_ports": int((live_spm.get("summary") or {}).get("unnamedPortsCount") or 0),
        "live_prom_slow_jobs_1s": int((live_ptl.get("summary") or {}).get("jobsOver1000ms") or 0),
        "live_host_nic_errs_24h": float((live_hne.get("summary") or {}).get("totalErrors24h") or 0.0),
        "live_pod_tuned_ndots": int((live_pdc.get("summary") or {}).get("tunedNdotsCount") or 0),
        "live_pod_root_gid0": int((live_pug.get("summary") or {}).get("explicitRootGid0Count") or 0),
        "live_pvc_claimed_gib": float((live_pam.get("summary") or {}).get("totalClaimedGiB") or 0.0),
        "live_prom_compactions_failed": int((live_pwc.get("summary") or {}).get("compactionsFailed") or 0),
        "live_seal_550_sha": str(live_s550.get("sha256") or "")[:12],
        "live_zero_restart_pct": float((live_prh.get("summary") or {}).get("cleanZeroRestartPct") or 0.0),
        "live_pod_volumes_total": int((live_pvt.get("summary") or {}).get("volumesTotal") or 0),
        "live_lifecycle_ready_pct": float((live_prg.get("summary") or {}).get("lifecycleReadinessPct") or 0.0),
        "live_reclaimable_ram_gib": float((live_pmh.get("summary") or {}).get("totalReclaimableGiB") or 0.0),
        "live_host_slab_gib": float((live_hma.get("summary") or {}).get("slabTotalGiB") or 0.0),
        "live_exec_probes_cnt": int((live_cpd.get("summary") or {}).get("execForkProbesCount") or 0),
        "live_clean_kernel_boundary": bool((live_psi2.get("summary") or {}).get("cleanKernelBoundary")),
        "live_legacy_ingress_ann": int((live_icl.get("summary") or {}).get("legacyAnnotationCount") or 0),
        "live_reclaimable_cpu_cores": float((live_pch.get("summary") or {}).get("totalReclaimableCores") or 0.0),
        "live_host_load5_per_core": float((live_hcs.get("summary") or {}).get("load5PerCore") or 0.0),
        "live_direct_exec_pct": float((live_caa.get("summary") or {}).get("directExecPct") or 0.0),
        "live_default_deny_in_pct": float((live_npd.get("summary") or {}).get("defaultDenyIngressPct") or 0.0),
        "live_lh_backup_vols": int((live_ljh.get("summary") or {}).get("backupVolumesTotal") or 0),
        "live_prom_relabel_drops": int((live_pth.get("summary") or {}).get("totalDroppedByRelabel") or 0),
        "live_host_disk_growth_24h": float((live_hdt.get("summary") or {}).get("maxGrowth24hGiB") or 0.0),
        "live_zero_grace_pods": int((live_ptg.get("summary") or {}).get("zeroSecondSigkillCount") or 0),
        "live_deploys_ha_cnt": int((live_dra.get("summary") or {}).get("haMultiReplicaCount") or 0),
        "live_orphan_pvcs_cnt": int((live_poc.get("summary") or {}).get("unmountedOrphanCount") or 0),
        "live_prom_churn_24h_ratio": float((live_psc2.get("summary") or {}).get("churnRatio24h") or 0.0),
        "live_host_uptime_days": float((live_hub2.get("summary") or {}).get("uptimeDays") or 0.0),
        "live_container_ready_pct": float((live_pps2.get("summary") or {}).get("containerReadyPct") or 0.0),
        "live_digest_pinned_pct": float((live_pid2.get("summary") or {}).get("digestPinnedPct") or 0.0),
        "live_ingress_fqdns_cnt": int((live_ihi.get("summary") or {}).get("uniqueHostsTotal") or 0),
        "live_prom_alert_rules_tot": int((live_pars.get("summary") or {}).get("alertingRulesTotal") or 0),
        "live_host_busy_1h_pct": float((live_hcsi.get("summary") or {}).get("busy1hPct") or 0.0),
        "live_alpha_seccomp_cnt": int((live_paa.get("summary") or {}).get("deprecatedAlphaSeccompCount") or 0),
        "live_sts_total_cnt": int((live_ssa.get("summary") or {}).get("statefulSetsTotal") or 0),
        "live_es_stores_cnt": int((live_ess.get("summary") or {}).get("storesReferencedCount") or 0),
        "live_cluster_cpu_burst_x": float((live_nrl.get("summary") or {}).get("clusterCpuBurstX") or 0.0),
        "live_host_peak_inode_pct": float((live_hdi.get("summary") or {}).get("peakInodeUsedPct") or 0.0),
        "live_ds_hostnet_cnt": int((live_dst.get("summary") or {}).get("hostNetworkCount") or 0),
        "live_dedicated_sa_pct": float((live_psu.get("summary") or {}).get("dedicatedSaPct") or 0.0),
        "live_portable_pathtype_pct": float((live_ipt2.get("summary") or {}).get("portablePathTypesPct") or 0.0),
        "live_prom_ns_observed": int((live_pns.get("summary") or {}).get("namespacesObserved") or 0),
        "live_host_tx_gib_24h": float((live_hnt.get("summary") or {}).get("totalTxGiB24h") or 0.0),
        "live_cron_forbid_cnt": int((live_chl.get("summary") or {}).get("forbidConcurrencyCount") or 0),
        "live_unprivileged_pct": float((live_pas.get("summary") or {}).get("unprivilegedPct") or 0.0),
        "live_sc_expandable_cnt": int((live_scp.get("summary") or {}).get("expandableCount") or 0),
        "live_cluster_cpu_actual_pct": float((live_cus.get("summary") or {}).get("cpuActualPct") or 0.0),
        "live_seal_400_mcp_sha": str(live_s400.get("sha256") or "")[:12],
        "live_init_ctrs_tot": int((live_pic.get("summary") or {}).get("initContainersTotal") or 0),
        "live_ns_both_guardrails_pct": float((live_nql.get("summary") or {}).get("bothGuardrailsPct") or 0.0),
        "live_svc_clusterips_cnt": int((live_sci.get("summary") or {}).get("allocatedClusterIps") or 0),
        "live_prom_sla_24h_pct": float((live_pdh.get("summary") or {}).get("fleetAvg24hPct") or 0.0),
        "live_host_conntrack_lim_pct": float((live_hkl.get("summary") or {}).get("conntrackUsedPct") or 0.0),
        "live_debug_shells_active": int((live_pec.get("summary") or {}).get("activeDebugShellsCount") or 0),
        "live_app_host_leaks": int((live_phn.get("summary") or {}).get("appNamespaceHostLeaks") or 0),
        "live_lh_snap_gib": float((live_lss.get("summary") or {}).get("totalSnapshotGiB") or 0.0),
        "live_prom_blocks_gib": float((live_pws.get("summary") or {}).get("blocksGiB") or 0.0),
        "live_seal_600_sha": str(live_s600.get("sha256") or "")[:12],
        "live_node_pod_density_pct": float((live_pnd.get("summary") or {}).get("peakNodeDensityPct") or 0.0),
        "live_no_privesc_pct": float((live_ppe.get("summary") or {}).get("hardenedPct") or 0.0),
        "live_netpol_wide_cidr": int((live_nps.get("summary") or {}).get("wideZeroCidrCount") or 0),
        "live_fleet_avg_mib_pod": float((live_npd2.get("summary") or {}).get("fleetAvgMiBPerPod") or 0.0),
        "live_host_majfault_s": float((live_hvp.get("summary") or {}).get("pgmajfaultPerSec") or 0.0),
        "live_controller_managed_pct": float((live_prp.get("summary") or {}).get("controllerManagedPct") or 0.0),
        "live_ro_mounts_pct": float((live_prm.get("summary") or {}).get("readOnlyPct") or 0.0),
        "live_lh_thin_saved_gib": float((live_lvf.get("summary") or {}).get("thinSavingsGiB") or 0.0),
        "live_prom_am_active": int((live_pas2.get("summary") or {}).get("activeAlertmanagers") or 0),
        "live_disk_peak_busy_pct": float((live_hdq.get("summary") or {}).get("peakBusyPct5m") or 0.0),
        "live_zero_token_pods_pct": float((live_pat.get("summary") or {}).get("zeroTokenPct") or 0.0),
        "live_rs_history_ratio": float((live_ras.get("summary") or {}).get("historyRatioX") or 0.0),
        "live_ingress_sso_mw_cnt": int((live_itv.get("summary") or {}).get("ssoOrAuth") or 0),
        "live_pod_net_total_kibps": float((live_pni.get("summary") or {}).get("totalClusterKiBps") or 0.0),
        "live_host_peak_temp_c": float((live_hct.get("summary") or {}).get("peakTempCelsius") or 0.0),
        "live_jobs_failed_cnt": int((live_jca.get("summary") or {}).get("failedCount") or 0),
        "live_nonroot_true_pct": float((live_prn.get("summary") or {}).get("nonRootPct") or 0.0),
        "live_shared_fqdns_cnt": int((live_idb.get("summary") or {}).get("sharedFqdnsCount") or 0),
        "live_prom_http_reqs_24h": int((live_phr.get("summary") or {}).get("totalRequests24h") or 0),
        "live_host_ntp_offset_ms": float((live_hnd.get("summary") or {}).get("offsetMs") or 0.0),
        "live_pull_secrets_uniq": int((live_pps3.get("summary") or {}).get("uniquePullSecretsCount") or 0),
        "live_drop_all_caps_pct": float((live_pcd.get("summary") or {}).get("dropAllPct") or 0.0),
        "live_pvc_claimed_gib_ns": float((live_psu2.get("summary") or {}).get("totalClaimedGiB") or 0.0),
        "live_ns_peak_mem_lim_pct": float((live_nle.get("summary") or {}).get("peakMemLimitPct") or 0.0),
        "live_host_avg_freq_mhz": float((live_hfg.get("summary") or {}).get("avgFreqMHz") or 0.0),
        "live_seal_loop500_sha": str(live_sl500.get("sha256") or "")[:12],
        "live_pod_startup_p95_s": float((live_psr.get("summary") or {}).get("p95StartupSec") or 0.0),
        "live_seccomp_eff_pct": float((live_psrd.get("summary") or {}).get("effectiveEnforcedPct") or 0.0),
        "live_lh_locality_vols": int((live_lrl.get("summary") or {}).get("volumesTotal") or 0),
        "live_prom_kib_per_series": float((live_pte.get("summary") or {}).get("kibPerSeries") or 0.0),
        "live_term_msg_fallback_pct": float((live_ptm.get("summary") or {}).get("fallbackPct") or 0.0),
        "live_ro_rootfs_by_ns_pct": float((live_prr2.get("summary") or {}).get("readOnlyPct") or 0.0),
        "live_svc_ha_balanced_cnt": int((live_seb.get("summary") or {}).get("haBalancedCount") or 0),
        "live_pod_disk_io_kibps": float((live_pdio.get("summary") or {}).get("totalClusterKiBps") or 0.0),
        "live_host_mapped_mib": float((live_hmfn.get("summary") or {}).get("mappedMiB") or 0.0),
        "live_spec_cpu_req_cores": float((live_prre.get("summary") or {}).get("totalCpuReqCores") or 0.0),
        "live_zero_app_hostports": bool((live_phpa.get("summary") or {}).get("zeroAppHostPorts")),
        "live_pvc_fs_mode_cnt": int((live_pvma.get("summary") or {}).get("filesystemModeCount") or 0),
        "live_prom_rule_fails_24h": int((live_pref.get("summary") or {}).get("totalFailures24h") or 0),
        "live_host_ro_mounts_cnt_hfre": int((live_hfre.get("summary") or {}).get("readOnlyCount") or 0),
        "live_deploys_high_hist_cnt": int((live_dpd.get("summary") or {}).get("highHistoryOver5Count") or 0),
        "live_zero_app_privileged": bool((live_ppca.get("summary") or {}).get("zeroAppPrivileged")),
        "live_ingress_paths_tot": int((live_ibp.get("summary") or {}).get("totalPaths") or 0),
        "live_cluster_rss_gib": float((live_nmrc.get("summary") or {}).get("totalRssGiB") or 0.0),
        "live_host_tcp_retr_pct": float((live_hntd.get("summary") or {}).get("retransmitRatioPct") or 0.0),
        "live_total_env_keys_cnt": int((live_pevd.get("summary") or {}).get("totalEnvKeys") or 0),
        "live_clean_proc_isolation": bool((live_ppmu.get("summary") or {}).get("cleanProcIsolation")),
        "live_lh_rpo26h_sla_pct": float((live_lbfs.get("summary") or {}).get("slaCompliancePct") or 0.0),
        "live_prom_peak_target_samples": int((live_pssl.get("summary") or {}).get("peakSamplesSingleTarget") or 0),
        "live_seal_650_sha": str(live_s650.get("sha256") or "")[:12],
        "live_priv_reg_share_pct": float((live_pirb.get("summary") or {}).get("privateSharePct") or 0.0),
        "live_es_owner_pol_pct": float((live_esri.get("summary") or {}).get("ownerCreationPolicyPct") or 0.0),
        "live_svc_types_cnt": int((live_std.get("summary") or {}).get("typesCount") or 0),
        "live_ns_peak_throttle_pct": float((live_ncts.get("summary") or {}).get("peakThrottledPct") or 0.0),
        "live_host_peak_space_pct": float((live_hdips.get("summary") or {}).get("peakSpaceUsedPct") or 0.0),
        "live_cron_enabled_cnt": int((live_csc.get("summary") or {}).get("enabledCount") or 0),
        "live_projected_vols_tot": int((live_pvpa.get("summary") or {}).get("projectedVolumesTotal") or 0),
        "live_stateful_pods_tot": int((live_pnd3.get("summary") or {}).get("statefulPodsTotal") or 0),
        "live_prom_relabel_drop_pct": float((live_ptre.get("summary") or {}).get("fleetReductionPct") or 0.0),
        "live_host_ctx_sw_s": float((live_hccr.get("summary") or {}).get("contextSwitchesPerSec") or 0.0),
        "live_fleet_sec_ctx_pct": float((live_pscc.get("summary") or {}).get("fleetSecurityScorePct") or 0.0),
        "live_ingress_tls_hosts_pct": float((live_ithm.get("summary") or {}).get("tlsHostCoveragePct") or 0.0),
        "live_lh_zero_engine_drift": bool((live_lvei.get("summary") or {}).get("zeroEngineDrift")),
        "live_pvc_fleet_used_pct": float((live_npe.get("summary") or {}).get("fleetUsedPct") or 0.0),
        "live_host_nics_up_cnt": int((live_hnib.get("summary") or {}).get("nicsUpCount") or 0),
        "live_qos_protected_pct_pqer": float((live_pqer.get("summary") or {}).get("protectedPct") or 0.0),
        "live_netpol_egress_pct": float((live_nper.get("summary") or {}).get("egressCoveragePct") or 0.0),
        "live_pvc_sizes_converged": bool((live_prc.get("summary") or {}).get("allSizesConverged")),
        "live_prom_slowest_scrape_ms": float((live_ptsi.get("summary") or {}).get("slowestScrapeMs") or 0.0),
        "live_host_entropy_pct": float((live_hkel.get("summary") or {}).get("entropyPct") or 0.0),
        "live_ns_zero_restart_pct": float((live_prvn.get("summary") or {}).get("zeroRestartPct") or 0.0),
        "live_zero_app_host_leaks": bool((live_phpin.get("summary") or {}).get("zeroAppLeaks")),
        "live_cert_soonest_days": float((live_itcem.get("summary") or {}).get("soonestExpiryDays") or 0.0),
        "live_mem_lim_headroom_gib": float((live_nmls.get("summary") or {}).get("totalHeadroomGiB") or 0.0),
        "live_host_disk_iops_tot": float((live_hdils.get("summary") or {}).get("totalIops") or 0.0),
        "live_seal_loop550_sha": str(live_sl550.get("sha256") or "")[:12],
        "live_sts_all_healthy": bool((live_spr.get("summary") or {}).get("allHealthy")),
        "live_pull_antipattern_cnt": int((live_pippa.get("summary") or {}).get("antiPatternCount") or 0),
        "live_blackbox_tls13_pct": float((live_btv.get("summary") or {}).get("tls13Pct") or 0.0),
        "live_host_boot_uptime_d": float((live_hsba.get("summary") or {}).get("uptimeDays") or 0.0),
        "live_ds_all_healthy": bool((live_dpr.get("summary") or {}).get("allHealthy")),
        "live_seccomp_gap_cnt": int((live_psag.get("summary") or {}).get("missingSeccompCount") or 0),
        "live_ingress_mw_cov_pct": float((live_irlc.get("summary") or {}).get("middlewareCoveragePct") or 0.0),
        "live_blackbox_probes_up": int((live_bplt.get("summary") or {}).get("probesUp") or 0),
        "live_host_ram_free_pct": float((live_hmsz.get("summary") or {}).get("memFreePct") or 0.0),
        "live_startup_probes_cnt": int((live_pspa.get("summary") or {}).get("startupProbeCount") or 0),
        "live_writable_rootfs_gaps": int((live_pwrg.get("summary") or {}).get("writableRootfsCount") or 0),
        "live_lh_max_snap_chain": int((live_lsct.get("summary") or {}).get("maxSnapshotsPerVolume") or 0),
        "live_go_services_cnt": int((live_pggm.get("summary") or {}).get("goServicesCount") or 0),
        "live_seal_500mcp_sha": str(live_sm500.get("sha256") or "")[:12],
        "live_pod_hostname_pins": int((live_pnsa.get("summary") or {}).get("hostnamePinnedCount") or 0),
        "live_nonroot_gap_cnt": int((live_prug.get("summary") or {}).get("missingNonRootCount") or 0),
        "live_tls_blocks_tot": int((live_itsr.get("summary") or {}).get("tlsBlocksTotal") or 0),
        "live_ns_net_bw_kibps": float((live_nnbs.get("summary") or {}).get("totalClusterKiBps") or 0.0),
        "live_host_fstypes_cnt": int((live_hdft.get("summary") or {}).get("fstypesCount") or 0),
        "live_grace_0s_cnt": int((live_ptgs.get("summary") or {}).get("zeroSecondCount") or 0),
        "live_added_caps_gaps": int((live_pcag.get("summary") or {}).get("containersWithAddedCaps") or 0),
        "live_lh_rwo_cnt": int((live_lvam.get("summary") or {}).get("rwoCount") or 0),
        "live_prom_fleet_up_pct": float((live_ptjh.get("summary") or {}).get("fleetUpPct") or 0.0),
        "live_seal_700_sha": str(live_s700.get("sha256") or "")[:12],
        "live_env_secret_key_refs": int((live_pesr.get("summary") or {}).get("totalSecretKeyRefs") or 0),
        "live_def_sa_token_cnt": int((live_pasg.get("summary") or {}).get("defaultSaWithTokenCount") or 0),
        "live_ingress_ann_keys": int((live_iai.get("summary") or {}).get("uniqueAnnotationKeys") or 0),
        "live_top_pod_mcpu": float((live_pcut.get("summary") or {}).get("topPodMillicores") or 0.0),
        "live_host_disk_wr_mibps": float((live_hdtit.get("summary") or {}).get("totalWriteMiBps") or 0.0),
        "live_init_sidecars_cnt": int((live_pics.get("summary") or {}).get("nativeSidecarRunningCount") or 0),
        "live_zero_app_hostpaths": bool((live_phmg.get("summary") or {}).get("zeroAppHostPaths")),
        "live_pvcs_all_bound": bool((live_pplg.get("summary") or {}).get("allBound")),
        "live_top_pod_mem_mib": float((live_pmut.get("summary") or {}).get("topPodMiB") or 0.0),
        "live_host_tcp_orphans": int((live_hnss.get("summary") or {}).get("tcpOrphan") or 0),
        "live_unique_cms_ref": int((live_pcra.get("summary") or {}).get("uniqueConfigMapsTotal") or 0),
        "live_privesc_gap_cnt": int((live_ppeg.get("summary") or {}).get("gapsCount") or 0),
        "live_headless_svcs_cnt": int((live_shi.get("summary") or {}).get("headlessServicesTotal") or 0),
        "live_prom_wal_trunc_fail": int((live_pwrh.get("summary") or {}).get("walTruncationsFailed") or 0),
        "live_host_cpu_iowait_pct": float((live_hcur.get("summary") or {}).get("iowaitPct") or 0.0),
        "live_limits_bounded_pct": float((live_prlg.get("summary") or {}).get("boundedPct") or 0.0),
        "live_es_failing_cnt": int((live_esse.get("summary") or {}).get("failingCount") or 0),
        "live_lh_vols_all_healthy": bool((live_lvrc.get("summary") or {}).get("allHealthy")),
        "live_prom_crit_alerts": int((live_pafl.get("summary") or {}).get("criticalCount") or 0),
        "live_host_root_free_gib": float((live_hdsf.get("summary") or {}).get("rootFreeGiB") or 0.0),
        "live_reqs_declared_pct": float((live_prrg.get("summary") or {}).get("requestedPct") or 0.0),
        "live_default_sa_pods": int((live_pdsu.get("summary") or {}).get("defaultSaPodsCount") or 0),
        "live_ing_max_paths": int((live_ihpc.get("summary") or {}).get("maxPathsSingleIngress") or 0),
        "live_cluster_cpu_burn_c": float((live_ncus.get("summary") or {}).get("totalClusterCores") or 0.0),
        "live_host_active_anon_gib": float((live_hmais.get("summary") or {}).get("activeAnonGiB") or 0.0),
        "live_seal_loop600_sha": str(live_sl600.get("sha256") or "")[:12],
        "live_ephem_lim_cov_pct": float((live_pesl.get("summary") or {}).get("limitCoveragePct") or 0.0),
        "live_ns_pss_labeled_pct": float((live_npse.get("summary") or {}).get("labeledPct") or 0.0),
        "live_sc_single_def_ok": bool((live_scda.get("summary") or {}).get("singleDefaultValid")),
        "live_coredns_servfail_qps": float((live_crat.get("summary") or {}).get("servfailQps") or 0.0),
        "live_deploy_rolling_pct": float((live_dusa.get("summary") or {}).get("zeroDowntimeStrategyPct") or 0.0),
        "live_pod_uid0_cnt": int((live_pugs.get("summary") or {}).get("explicitUid0Count") or 0),
        "live_svc_selector_orphans": int((live_sso.get("summary") or {}).get("zeroReadyOrphansCount") or 0),
        "live_traefik_24h_reqs": int((live_te24.get("summary") or {}).get("totalRequests24h") or 0),
        "live_host_softirq_pct_hcss": float((live_hcss.get("summary") or {}).get("softirqPct") or 0.0),
        "live_seal_550mcp_sha": str(live_sm550.get("sha256") or "")[:12],
        "live_job_ttl_cov_pct": float((live_jtac.get("summary") or {}).get("ttlConfiguredPct") or 0.0),
        "live_app_dns_overrides": int((live_phad.get("summary") or {}).get("appDnsOverridesCount") or 0),
        "live_orphan_pvcs_cnt_pouw": int((live_pouw.get("summary") or {}).get("unmountedOrphanPvcs") or 0),
        "live_prom_samples_scrape": int((live_pcbj.get("summary") or {}).get("totalSamplesPerScrape") or 0),
        "live_sts_auto_rollout_pct": float((live_stus.get("summary") or {}).get("automatedRolloutPct") or 0.0),
        "live_apparmor_unconfined": int((live_paaa.get("summary") or {}).get("explicitUnconfinedCount") or 0),
        "live_ingress_dangling_cnt": int((live_ibsv.get("summary") or {}).get("danglingRefsCount") or 0),
        "live_prom_targets_down_ptdw": int((live_ptdw.get("summary") or {}).get("targetsDown") or 0),
        "live_host_disk_max_util_pct": float((live_hdq.get("summary") or {}).get("maxBusyUtilPct") or 0.0),
        "live_seal_750_sha": str(live_s750.get("sha256") or "")[:12],
        "live_ds_auto_rollout_pct": float((live_dsus.get("summary") or {}).get("automatedRolloutPct") or 0.0),
        "live_app_host_ns_viol": int((live_pipn.get("summary") or {}).get("appHostNamespaceViolations") or 0),
        "live_cluster_ws_ram_gib": float((live_nmus.get("summary") or {}).get("totalWorkingSetGiB") or 0.0),
        "live_host_nic_errs_24h_hnie": int((live_hnie.get("summary") or {}).get("totalErrors24h") or 0),
        "live_pod_prio_prot_pct": float((live_ppca.get("summary") or {}).get("protectedPct") or 0.0),
        "live_pod_vols_total": int((live_pvti.get("summary") or {}).get("totalVolumesMounted") or 0),
        "live_svc_etp_local_pct": float((live_setp.get("summary") or {}).get("clientIpPreservedPct") or 0.0),
        "live_prom_head_series_pscr": int((live_pscr.get("summary") or {}).get("headSeries") or 0),
        "live_host_page_cache_gib": float((live_hmps.get("summary") or {}).get("pageCacheGiB") or 0.0),
        "live_pod_custom_dns_cnt": int((live_pdca.get("summary") or {}).get("customDnsConfigPods") or 0),
        "live_pod_shared_pid_cnt": int((live_pspn.get("summary") or {}).get("sharedProcessNsPods") or 0),
        "live_pvc_top_fill_pct": float((live_pcut.get("summary") or {}).get("peakUsedPct") or 0.0),
        "live_prom_blocks_gib_psbw": float((live_psbw.get("summary") or {}).get("storageBlocksGiB") or 0.0),
        "live_host_intr_rate": float((live_hcif.get("summary") or {}).get("interruptsPerSec") or 0.0),
        "live_ha_spread_cov_pct": float((live_pasa.get("summary") or {}).get("spreadCoveragePct") or 0.0),
        "live_sa_total_cnt": int((live_saip.get("summary") or {}).get("serviceAccountsTotal") or 0),
        "live_np_deny_egress_pct": float((live_npde.get("summary") or {}).get("coveragePct") or 0.0),
        "live_prom_rule_slowest_ms": float((live_prgd.get("summary") or {}).get("slowestGroupMs") or 0.0),
        "live_host_fs_peak_pct": float((live_hfsp.get("summary") or {}).get("peakUsedPct") or 0.0),
        "live_prestop_cov_pct_plha": float((live_plha.get("summary") or {}).get("preStopCoveragePct") or 0.0),
        "live_env_bindings_tot": int((live_pevs.get("summary") or {}).get("totalEnvBindings") or 0),
        "live_ing_pathtype_exp_pct": float((live_ipta.get("summary") or {}).get("explicitPathTypePct") or 0.0),
        "live_bb_http_avail_pct": float((live_bhsm.get("summary") or {}).get("availabilityPct") or 0.0),
        "live_host_tcp_estab_hntw": int((live_hntw.get("summary") or {}).get("tcpEstablished") or 0),
        "live_pod_always_rp_cnt": int((live_prpa.get("summary") or {}).get("alwaysRestartPods") or 0),
        "live_fsg_fast_mount_pct": float((live_pfsg.get("summary") or {}).get("fastMountOptPct") or 0.0),
        "live_pvc_peak_inode_pct": float((live_piut.get("summary") or {}).get("peakInodeUsedPct") or 0.0),
        "live_prom_api_rps": float((live_phrr.get("summary") or {}).get("totalApiRps5m") or 0.0),
        "live_host_disk_write_mibs": float((live_hdrw.get("summary") or {}).get("totalWriteMiBs") or 0.0),
        "live_seal_loop650_sha": str(live_sl650.get("sha256") or "")[:12],
        "live_init_lim_cov_pct": float((live_pici.get("summary") or {}).get("limitsCoveragePct") or 0.0),
        "live_caps_drop_all_pct": float((live_pcdm.get("summary") or {}).get("dropAllPct") or 0.0),
        "live_svc_named_ports_pct": float((live_sppa.get("summary") or {}).get("namedPortsPct") or 0.0),
        "live_prom_slowest_scrape_ms_psew": float((live_psew.get("summary") or {}).get("slowestScrapeMs") or 0.0),
        "live_pod_max_grace_s": int((live_ptgd.get("summary") or {}).get("maxGracePeriodSec") or 0),
        "live_ro_vol_mounts_pct": float((live_prma.get("summary") or {}).get("readOnlyPct") or 0.0),
        "live_ing_tls_hosts_pct": float((live_ithc.get("summary") or {}).get("tlsCoveragePct") or 0.0),
        "live_go_heap_tot_mib": float((live_pggw.get("summary") or {}).get("totalHeapInuseMiB") or 0.0),
        "live_host_load5_ratio": float((live_hclp.get("summary") or {}).get("load5PerCoreRatio") or 0.0),
        "live_seal_600mcp_sha": str(live_sm600.get("sha256") or "")[:12],
        "live_probes_rdy_pct": float((live_plrm.get("summary") or {}).get("readinessPct") or 0.0),
        "live_priv_esc_false_pct": float((live_pape.get("summary") or {}).get("enforcedPct") or 0.0),
        "live_sc_claimed_gib": float((live_pscd.get("summary") or {}).get("totalClaimedGiB") or 0.0),
        "live_prom_proc_rss_mib": float((live_ppfm.get("summary") or {}).get("totalRssMiB") or 0.0),
        "live_cpu_burst_ratio": float((live_prro.get("summary") or {}).get("clusterCpuBurstRatio") or 0.0),
        "live_runas_nonroot_pct": float((live_prnm.get("summary") or {}).get("enforcedPct") or 0.0),
        "live_ing_tls_cfg_pct": float((live_itsr.get("summary") or {}).get("tlsConfiguredPct") or 0.0),
        "live_prom_sd_targets_tot": int((live_ptsp.get("summary") or {}).get("totalDiscoveredTargets") or 0),
        "live_host_nic_max_gbps": float((live_hnsm.get("summary") or {}).get("maxLinkSpeedGbps") or 0.0),
        "live_seal_800_sha": str(live_s800.get("sha256") or "")[:12],
        "live_qos_oom_prot_pct": float((live_pqcm.get("summary") or {}).get("oomProtectedPct") or 0.0),
        "live_seccomp_hard_pct": float((live_pspm.get("summary") or {}).get("hardenedPct") or 0.0),
        "live_cluster_disk_io_mibs": float((live_ndis.get("summary") or {}).get("totalDiskIoMiBs") or 0.0),
        "live_host_pgmajfault_s": float((live_hmvf.get("summary") or {}).get("majorFaultsPerSec") or 0.0),
        "live_envfrom_refs_tot": int((live_pefi.get("summary") or {}).get("totalEnvFromRefs") or 0),
        "live_hostpath_uniq_dirs": int((live_phpb.get("summary") or {}).get("distinctHostPaths") or 0),
        "live_svc_stateless_pct": float((live_ssaa.get("summary") or {}).get("statelessPct") or 0.0),
        "live_prom_retention_days": float((live_ptrw.get("summary") or {}).get("retentionSpanDays") or 0.0),
        "live_host_cpu_skew_pct": float((live_hpcb.get("summary") or {}).get("coreSkewPct") or 0.0),
        "live_deploy_hist_hygiene_pct": float((live_drha.get("summary") or {}).get("hygienePct") or 0.0),
        "live_digest_pin_matrix_pct": float((live_pidp.get("summary") or {}).get("pinnedPct") or 0.0),
        "live_lh_thin_savings_pct": float((live_lhsa.get("summary") or {}).get("thinProvisionSavingsPct") or 0.0),
        "live_prom_samples_s": float((live_pwss.get("summary") or {}).get("samplesPerSec5m") or 0.0),
        "live_host_write_iops": float((live_hdio.get("summary") or {}).get("totalWriteIops") or 0.0),
        "live_pod_nodesel_cnt": int((live_pnaa.get("summary") or {}).get("withNodeSelector") or 0),
        "live_ro_rootfs_matrix_pct": float((live_prrm.get("summary") or {}).get("readOnlyPct") or 0.0),
        "live_ing_class_exp_pct": float((live_icds.get("summary") or {}).get("explicitPct") or 0.0),
        "live_prom_peak_scrape_ms": float((live_ptth.get("summary") or {}).get("peakScrapeMs") or 0.0),
        "live_host_dirty_mib": float((live_hmdw.get("summary") or {}).get("dirtyMiB") or 0.0),
        "live_cports_unpriv_pct": float((live_pcpi.get("summary") or {}).get("unprivilegedPortPct") or 0.0),
        "live_automount_matrix_pct": float((live_patm.get("summary") or {}).get("hardenedPct") or 0.0),
        "live_sc_expandable_pct": float((live_pvbm.get("summary") or {}).get("expandablePct") or 0.0),
        "live_prom_ns_avail_pct": float((live_ptbn.get("summary") or {}).get("availabilityPct") or 0.0),
        "live_host_tcp_retrans_pct": float((live_hntr.get("summary") or {}).get("retransRatioPct") or 0.0),
        "live_pull_cache_matrix_pct": float((live_pppm.get("summary") or {}).get("cacheFriendlyPct") or 0.0),
        "live_app_hostports_matrix": int((live_phpm.get("summary") or {}).get("appHostPorts") or 0),
        "live_svcs_matrix_tot": int((live_sctm.get("summary") or {}).get("servicesTotal") or 0),
        "live_prom_top_target_samp": int((live_ptst.get("summary") or {}).get("maxTargetSamples") or 0),
        "live_host_commit_ratio_pct_hmsc": float((live_hmsc.get("summary") or {}).get("commitRatioPct") or 0.0),
        "live_seal_loop700_sha": str(live_sl700.get("sha256") or "")[:12],
        "live_ephemeral_debug_cnt": int((live_pecw.get("summary") or {}).get("activeEphemeralContainers") or 0),
        "live_app_priv_matrix_cnt": int((live_ppmx.get("summary") or {}).get("appPrivilegedContainers") or 0),
        "live_lh_robust_pct": float((live_lhrm.get("summary") or {}).get("healthyPct") or 0.0),
        "live_am_notif_fail_tot": int((live_amnr.get("summary") or {}).get("notificationsFailedTotal") or 0),
        "live_term_std_path_pct": float((live_ptlp.get("summary") or {}).get("standardPathPct") or 0.0),
        "live_custom_sysctls_cnt": int((live_pssa.get("summary") or {}).get("customSysctlPods") or 0),
        "live_ep_notready_tot": int((live_enrw.get("summary") or {}).get("notReadyAddressesTotal") or 0),
        "live_prom_series_added": int((live_ptss.get("summary") or {}).get("totalSeriesAdded") or 0),
        "live_host_disk_await_ms": float((live_hdal.get("summary") or {}).get("peakAwaitMs") or 0.0),
        "live_seal_650mcp_sha": str(live_sm650.get("sha256") or "")[:12],
        "live_emptydir_lim_pct": float((live_pvel.get("summary") or {}).get("boundedPct") or 0.0),
        "live_ded_sa_matrix_pct": float((live_psum.get("summary") or {}).get("dedicatedPct") or 0.0),
        "live_ing_hosts_by_ns": int((live_itcn.get("summary") or {}).get("routedHostsTotal") or 0),
        "live_prom_kept_max": int((live_ptpr.get("summary") or {}).get("maxKeptSamples") or 0),
        "live_startup_matrix_pct": float((live_pspm2.get("summary") or {}).get("startupProbePct") or 0.0),
        "live_app_pid_ipc_viol": int((live_phpi.get("summary") or {}).get("appViolations") or 0),
        "live_pvc_rwo_matrix_cnt": int((live_pamm.get("summary") or {}).get("rwoCount") or 0),
        "live_prom_relabel_drop_pct_ptrd": float((live_ptrd.get("summary") or {}).get("relabelDropSavingsPct") or 0.0),
        "live_host_nic_rx_mbps": float((live_hnmb.get("summary") or {}).get("totalRxMbps") or 0.0),
        "live_seal_850_sha": str((live_s850.get("summary") or {}).get("sha256Short") or ""),
        "live_pod_max_grace_sec": int((live_ptgp.get("summary") or {}).get("maxGraceSec") or 0),
        "live_pod_hostnet_iso_pct": float((live_phnm.get("summary") or {}).get("isolatedPct") or 0.0),
        "live_pvc_fs_cnt": int((live_pvmm.get("summary") or {}).get("filesystemCount") or 0),
        "live_host_ctx_sw_sec": float((live_hcsp.get("summary") or {}).get("contextSwitchesPerSec") or 0.0),
        "live_pod_dns_cf_cnt": int((live_pdpm.get("summary") or {}).get("clusterFirstCount") or 0),
        "live_pod_apparmor_unconf": int((live_paam.get("summary") or {}).get("unconfinedPods") or 0),
        "live_svc_ports_total": int((live_sppm.get("summary") or {}).get("portsTotal") or 0),
        "live_prom_slowest_ms": float((live_ptsd.get("summary") or {}).get("slowestDurationMs") or 0.0),
        "live_host_sockets_used": int((live_hnss.get("summary") or {}).get("socketsUsedTotal") or 0),
        "live_pod_wild_tols": int((live_ptcm.get("summary") or {}).get("wildcardTolerationPods") or 0),
        "live_hp_ro_pct": float((live_phrm.get("summary") or {}).get("readOnlyPct") or 0.0),
        "live_pvc_bound_pct": float((live_ppas.get("summary") or {}).get("boundPct") or 0.0),
        "live_prom_fleet_up_pct_ptur": float((live_ptur.get("summary") or {}).get("fleetUpPct") or 0.0),
        "live_host_cache_pct": float((live_hmbc.get("summary") or {}).get("reclaimableCachePct") or 0.0),
        "live_img_pinned_pct": float((live_pitl.get("summary") or {}).get("pinnedPct") or 0.0),
        "live_userns_iso_pct": float((live_piuu.get("summary") or {}).get("userNsAdoptionPct") or 0.0),
        "live_svc_ext_ips": int((live_seiw.get("summary") or {}).get("externalIPsServices") or 0),
        "live_prom_sd_targets": int((live_ptsp.get("summary") or {}).get("discoveredTargetsTotal") or 0),
        "live_disk_peak_busy_pct_hdub": float((live_hdub.get("summary") or {}).get("peakBusyPct") or 0.0),
        "live_max_env_count": int((live_pevc.get("summary") or {}).get("maxEnvCount") or 0),
        "live_app_risky_caps": int((live_pcaw.get("summary") or {}).get("nonSystemRiskyCaps") or 0),
        "live_pvc_sc_used": int((live_pscr.get("summary") or {}).get("storageClassesUsed") or 0),
        "live_prom_slowest_avg_ms": float((live_ptsi.get("summary") or {}).get("slowestAvgMs") or 0.0),
        "live_host_cpu_idle_pct": float((live_hcss.get("summary") or {}).get("idlePct") or 0.0),
        "live_term_msg_fb_pct": float((live_ptmp.get("summary") or {}).get("fallbackPct") or 0.0),
        "live_proc_unmasked_cnt": int((live_ppmp.get("summary") or {}).get("unmaskedCount") or 0),
        "live_ing_mw_cov_pct": float((live_iasm.get("summary") or {}).get("middlewareCoveragePct") or 0.0),
        "live_prom_head_series_pthc": int((live_pthc.get("summary") or {}).get("headSeries") or 0),
        "live_nic_clean_wire": bool((live_hned.get("summary") or {}).get("cleanWire")),
        "live_seal_loop_750_sha": str((live_sl750.get("summary") or {}).get("sha256Short") or ""),
        "live_custom_cmd_cnt": int((live_pwda.get("summary") or {}).get("customCommandCount") or 0),
        "live_app_uid0_cnt": int((live_pruz.get("summary") or {}).get("nonSystemUid0Containers") or 0),
        "live_lh_pool_used_pct": float((live_lrhr.get("summary") or {}).get("poolUsedPct") or 0.0),
        "live_host_peak_inode_pct_hfip": float((live_hfip.get("summary") or {}).get("peakInodeUsedPct") or 0.0),
        "live_req_both_pct": float((live_prrm.get("summary") or {}).get("bothRequestsPct") or 0.0),
        "live_host_aliases_pods": int((live_phaa.get("summary") or {}).get("podsWithHostAliases") or 0),
        "live_svc_headless_cnt": int((live_shcm.get("summary") or {}).get("headlessCount") or 0),
        "live_prom_15s_budget_pct": float((live_ptst.get("summary") or {}).get("peakBudget15sPct") or 0.0),
        "live_host_anon_gib": float((live_hmas.get("summary") or {}).get("anonPagesGiB") or 0.0),
        "live_seal_700mcp_sha": str((live_sm700.get("summary") or {}).get("sha256Short") or ""),
        "live_distinct_regs": int((live_pird.get("summary") or {}).get("distinctRegistries") or 0),
        "live_sec_ro_mounts_pct": float((live_prsm.get("summary") or {}).get("readOnlyPct") or 0.0),
        "live_large_pvcs_50g": int((live_pcbh.get("summary") or {}).get("largePvcsOver50Gi") or 0),
        "live_prom_down_targets": int((live_pter.get("summary") or {}).get("downTargetsTotal") or 0),
        "live_liveness_tight_1s": int((live_pslt.get("summary") or {}).get("tightTimeoutLe1s") or 0),
        "live_app_sens_hp": int((live_phre.get("summary") or {}).get("nonSystemSensitivePaths") or 0),
        "live_ing_tls_sec_pct": float((live_ibpt.get("summary") or {}).get("tlsSecretPct") or 0.0),
        "live_prom_max_lag_s": float((live_ptss2.get("summary") or {}).get("maxLagSec") or 0.0),
        "live_disk_write_mbs": float((live_hdwt.get("summary") or {}).get("totalWriteMBs") or 0.0),
        "live_seal_900_sha": str((live_s900.get("summary") or {}).get("sha256Short") or ""),
        "live_single_ctr_pods": int((live_pcch.get("summary") or {}).get("singleContainerPods") or 0),
        "live_fsg_fast_mount_pct_pfpm": float((live_pfpm.get("summary") or {}).get("fastMountPct") or 0.0),
        "live_pvc_labeled_pct": float((live_plah.get("summary") or {}).get("labeledPct") or 0.0),
        "live_load5_per_core": float((live_hcla.get("summary") or {}).get("load5PerCore") or 0.0),
        "live_deploy_rolling_pct2": float((live_dmsu.get("summary") or {}).get("rollingPct") or 0.0),
        "live_nonroot_gid_pct": float((live_prgf.get("summary") or {}).get("explicitNonRootGidPct") or 0.0),
        "live_ep_ha_bal_pct": float((live_sebr.get("summary") or {}).get("haBalancedPct") or 0.0),
        "live_prom_top_job_share": float((live_ptsj.get("summary") or {}).get("topJobSharePct") or 0.0),
        "live_tcp_curr_estab": int((live_htel.get("summary") or {}).get("currEstab") or 0),
        "live_sts_vct_tot": int((live_svct.get("summary") or {}).get("volumeClaimTemplatesTotal") or 0),
        "live_proj_sa_tokens": int((live_ppvs.get("summary") or {}).get("boundSaTokenSources") or 0),
        "live_ing_san_cov_pct": float((live_ihts.get("summary") or {}).get("sanCoveragePct") or 0.0),
        "live_prom_peak_tgt_samp": int((live_pslh.get("summary") or {}).get("peakSingleTargetSamples") or 0),
        "live_slab_reclaim_pct": float((live_hmsr.get("summary") or {}).get("reclaimablePct") or 0.0),
        "live_ds_rolling_pct": float((live_dusa.get("summary") or {}).get("rollingPct") or 0.0),
        "live_vol_types_cnt": int((live_pvts.get("summary") or {}).get("distinctTypes") or 0),
        "live_np_prot_ns": int((live_npsc.get("summary") or {}).get("namespacesProtected") or 0),
        "live_prom_heavy_avg": float((live_ptjh.get("summary") or {}).get("heaviestAvgSamples") or 0.0),
        "live_host_clean_udp": bool((live_huir.get("summary") or {}).get("cleanUdp")),
        "live_cj_active_cnt": int((live_cjsa.get("summary") or {}).get("activeCount") or 0),
        "live_app_hostns_cnt": int((live_phns.get("summary") or {}).get("nonSystemHostNsPods") or 0),
        "live_pvc_all_healthy": bool((live_putw.get("summary") or {}).get("allHealthy")),
        "live_prom_churn_pct": float((live_ptbm.get("summary") or {}).get("fleetChurnPct") or 0.0),
        "live_host_uptime_days_hceb": float((live_hceb.get("summary") or {}).get("uptimeDays") or 0.0),
        "live_pull_sec_pods": int((live_pips.get("summary") or {}).get("withPullSecretsPods") or 0),
        "live_cm_ro_pct": float((live_prcm.get("summary") or {}).get("readOnlyPct") or 0.0),
        "live_svc_itp_local": int((live_sitp.get("summary") or {}).get("localPolicyCount") or 0),
        "live_prom_rule_fails": int((live_pref.get("summary") or {}).get("evalFailuresTotal") or 0),
        "live_host_ecc_clean": bool((live_hmhv.get("summary") or {}).get("zeroEccCorruption")),
        "live_seal_loop_800_sha": str((live_sl800.get("summary") or {}).get("sha256Short") or ""),
        "live_zero_restart_top_pct": float((live_prct.get("summary") or {}).get("zeroRestartPct") or 0.0),
        "live_hostns_app_viol": int((live_phne.get("summary") or {}).get("nonSystemViolations") or 0),
        "live_lh_thin_fill_pct": float((live_lvap.get("summary") or {}).get("thinEfficiencyPct") or 0.0),
        "live_disk_max_qdepth": int((live_hdqm.get("summary") or {}).get("maxInFlightQueue") or 0),
        "live_sys_crit_pods": int((live_pppa.get("summary") or {}).get("systemCriticalPods") or 0),
        "live_unsafe_sysctls": int((live_psaa.get("summary") or {}).get("unsafeSysctlPods") or 0),
        "live_ing_def_backend": int((live_idbw.get("summary") or {}).get("withDefaultBackend") or 0),
        "live_prom_ns_up_pct": float((live_ptun.get("summary") or {}).get("fleetUpPct") or 0.0),
        "live_softnet_clean": bool((live_hsps.get("summary") or {}).get("zeroSoftnetDrops")),
        "live_seal_750mcp_sha": str((live_sm750.get("summary") or {}).get("sha256Short") or ""),
        "live_long_grace_pods": int((live_ptgl.get("summary") or {}).get("longGracePodsOver60s") or 0),
        "live_seccomp_enf_list_pct": float((live_psul.get("summary") or {}).get("enforcedPct") or 0.0),
        "live_largest_pvc_gib": float((live_psct.get("summary") or {}).get("largestPvcGiB") or 0.0),
        "live_prom_down_list_cnt": int((live_ptdl.get("summary") or {}).get("downTargetsCount") or 0),
        "live_oom_hist_cnt": int((live_pohw.get("summary") or {}).get("oomKilledContainers") or 0),
        "live_eff_nonroot_pct": float((live_pnem.get("summary") or {}).get("effectiveNonRootPct") or 0.0),
        "live_svc_stateless_pct2": float((live_ssat.get("summary") or {}).get("statelessPct") or 0.0),
        "live_prom_wal_corrupt_pwct": int((live_pwct.get("summary") or {}).get("walCorruptions") or 0),
        "live_host_peak_kern_irq": float((live_hcit.get("summary") or {}).get("peakKernelIrqPct") or 0.0),
        "live_seal_950_sha": str((live_s950.get("summary") or {}).get("sha256Short") or ""),
        "live_term_log_fb_pct": float((live_ptlf.get("summary") or {}).get("fallbackCoveragePct") or 0.0),
        "live_seccomp_expl_pct": float((live_psea.get("summary") or {}).get("explicitSafePct") or 0.0),
        "live_pvc_bound_gib": float((live_pbvm.get("summary") or {}).get("totalBoundGiB") or 0.0),
        "live_host_conntrack_pct": float((live_hctr.get("summary") or {}).get("utilizationPct") or 0.0),
        "live_failed_evicted_pods": int((live_pefw.get("summary") or {}).get("totalFailedOrEvicted") or 0),
        "live_waiting_pull_crash": int((live_pipb.get("summary") or {}).get("totalWaitingErrors") or 0),
        "live_netpol_ns_cov_pct": float((live_npng.get("summary") or {}).get("coveragePct") or 0.0),
        "live_am_active_silences": int((live_pams.get("summary") or {}).get("activeSilences") or 0),
        "live_host_peak_temp_c_hctt": float((live_hctt.get("summary") or {}).get("peakTempC") or 0.0),
        "live_dep_paused_cnt": int((live_dprw.get("summary") or {}).get("pausedCount") or 0),
        "live_cap_drop_all_pct": float((live_pcda.get("summary") or {}).get("dropAllPct") or 0.0),
        "live_lb_pending_cnt": int((live_slbw.get("summary") or {}).get("pendingLoadBalancers") or 0),
        "live_prom_compact_fail": int((live_ptcs.get("summary") or {}).get("compactionsFailed") or 0),
        "live_host_maj_faults_s": float((live_hmpf.get("summary") or {}).get("majorFaultsPerSec") or 0.0),
        "live_sts_ready_pct": float((live_sopa.get("summary") or {}).get("readyPct") or 0.0),
        "live_sa_token_dis_pct": float((live_pate.get("summary") or {}).get("disabledPct") or 0.0),
        "live_ing_tls_sec_pct_itsp": float((live_itsp.get("summary") or {}).get("tlsCoveragePct") or 0.0),
        "live_prom_rules_missed": int((live_prgm.get("summary") or {}).get("totalMissedIterations") or 0),
        "live_host_kern_ov_pct": float((live_hmkp.get("summary") or {}).get("kernelOverheadPct") or 0.0),
        "live_cj_safe_conc_pct": float((live_cjcp.get("summary") or {}).get("safeConcurrencyPct") or 0.0),
        "live_readiness_cov_pct": float((live_prpc.get("summary") or {}).get("readinessCoveragePct") or 0.0),
        "live_pvc_rwo_cnt": int((live_pamb.get("summary") or {}).get("rwoCount") or 0),
        "live_prom_top10_reqs": int((live_phhs.get("summary") or {}).get("top10RequestsTotal") or 0),
        "live_host_nic_mbps": float((live_hpnt.get("summary") or {}).get("totalMbps") or 0.0),
        "live_liveness_cov_pct": float((live_plpc.get("summary") or {}).get("livenessCoveragePct") or 0.0),
        "live_priv_app_viol": int((live_ppcw.get("summary") or {}).get("privilegedAppViolations") or 0),
        "live_svc_blackholes": int((live_sepm.get("summary") or {}).get("zeroReadyBlackholes") or 0),
        "live_prom_head_ser": int((live_pthg.get("summary") or {}).get("headSeries") or 0),
        "live_host_ctx_sw_s_hcsr": float((live_hcsr.get("summary") or {}).get("contextSwitchesPerSec") or 0.0),
        "live_seal_loop_850_sha": str((live_sl850.get("summary") or {}).get("sha256Short") or ""),
        "live_ds_ready_pct": float((live_dstc.get("summary") or {}).get("readyPct") or 0.0),
        "live_workload_hp_cnt": int((live_phpm.get("summary") or {}).get("workloadHostPaths") or 0),
        "live_pvc_pending_cnt_ppca": int((live_ppca.get("summary") or {}).get("pendingCount") or 0),
        "live_host_tcp_tw_htwo": int((live_htwo.get("summary") or {}).get("tcpTimeWait") or 0),
        "live_startup_cov_pct": float((live_pspc.get("summary") or {}).get("startupCoveragePct") or 0.0),
        "live_ro_rootfs_expl_pct": float((live_prre.get("summary") or {}).get("readOnlyPct") or 0.0),
        "live_headless_svcs_cnt_scna": int((live_scna.get("summary") or {}).get("headlessServicesCount") or 0),
        "live_am_notif_fail_ig": int((live_pant.get("summary") or {}).get("notificationsFailed") or 0),
        "live_host_disk_w_io": float((live_hdtw.get("summary") or {}).get("peakWeightedIo") or 0.0),
        "live_seal_800mcp_sha": str((live_sm800.get("summary") or {}).get("sha256Short") or ""),
        "live_envfrom_ctrs": int((live_pces.get("summary") or {}).get("containersWithEnvFrom") or 0),
        "live_workload_hostnet": int((live_phne2.get("summary") or {}).get("workloadHostNetwork") or 0),
        "live_pvc_retain_pct": float((live_prpd.get("summary") or {}).get("retainPct") or 0.0),
        "live_host_iowait_pct": float((live_hcir.get("summary") or {}).get("iowaitPct") or 0.0),
        "live_dep_soak_pct": float((live_dmrs.get("summary") or {}).get("soakCoveragePct") or 0.0),
        "live_pods_fsgroup_cnt": int((live_psga.get("summary") or {}).get("withFsGroupCount") or 0),
        "live_ing_pathtype_pct": float((live_iptd.get("summary") or {}).get("explicitPathTypePct") or 0.0),
        "live_prom_scrape_p95_ms": float((live_psdp.get("summary") or {}).get("p95ScrapeMs") or 0.0),
        "live_host_mem_avail_pct": float((live_hmar.get("summary") or {}).get("availablePct") or 0.0),
        "live_seal_1000_sha": str((live_s1000.get("summary") or {}).get("sha256Short") or ""),
        "live_qos_oom_prot_pct_pqcb": float((live_pqcb.get("summary") or {}).get("oomProtectedPct") or 0.0),
        "live_init_ctr_lim_pct": float((live_pici.get("summary") or {}).get("limitsCoveragePct") or 0.0),
        "live_pvc_mounted_pct": float((live_pmvu.get("summary") or {}).get("mountedPct") or 0.0),
        "live_prom_chunks_ratio": float((live_pthc.get("summary") or {}).get("chunksPerSeries") or 0.0),
        "live_subpath_cm_cnt": int((live_pvsu.get("summary") or {}).get("configMapSubPathCount") or 0),
        "live_digest_pin_pct2": float((live_pidt.get("summary") or {}).get("digestPinnedPct") or 0.0),
        "live_netpol_egress_pct_nper": float((live_nper.get("summary") or {}).get("egressAdoptionPct") or 0.0),
        "live_prom_sd_configs": int((live_psdc.get("summary") or {}).get("scrapeConfigsCount") or 0),
        "live_host_alloc_fds": int((live_hfdh.get("summary") or {}).get("allocatedFds") or 0),
        "live_prestop_cov_pct_pclh": float((live_pclh.get("summary") or {}).get("preStopCoveragePct") or 0.0),
        "live_nonroot_enf_pct": float((live_prnl.get("summary") or {}).get("enforcedPct") or 0.0),
        "live_sc_def_cnt": int((live_psda.get("summary") or {}).get("defaultClassesCount") or 0),
        "live_prom_active_q": int((live_peqc.get("summary") or {}).get("activeQueries") or 0),
        "live_host_arp_tot": int((live_harn.get("summary") or {}).get("totalArpEntries") or 0),
        "live_env_downward_cnt": int((live_pevf.get("summary") or {}).get("downwardApiCount") or 0),
        "live_no_privesc_pct_pape": float((live_pape.get("summary") or {}).get("hardenedPct") or 0.0),
        "live_svc_extname_cnt": int((live_sena.get("summary") or {}).get("externalNameCount") or 0),
        "live_prom_inner_evals": int((live_peql.get("summary") or {}).get("innerEvalCount") or 0),
        "live_host_write_iops_hdrw": float((live_hdrw.get("summary") or {}).get("totalWriteIops") or 0.0),
        "live_always_pull_cnt": int((live_pcia.get("summary") or {}).get("alwaysPullCount") or 0),
        "live_unbounded_tmpfs": int((live_pedm.get("summary") or {}).get("unboundedTmpfsCount") or 0),
        "live_ing_collisions": int((live_idhw.get("summary") or {}).get("collisionsCount") or 0),
        "live_prom_ret_days": float((live_ptbl.get("summary") or {}).get("retentionSpanDays") or 0.0),
        "live_host_load5_core": float((live_hlvc.get("summary") or {}).get("load5mPerCore") or 0.0),
        "live_short_grace_pods": int((live_ptgz.get("summary") or {}).get("shortGraceUnder10s") or 0),
        "live_nonroot_gid_pct_prge": float((live_prge.get("summary") or {}).get("explicitNonRootGidPct") or 0.0),
        "live_pvc_expl_sc_pct": float((live_pbws.get("summary") or {}).get("explicitClassPct") or 0.0),
        "live_prom_symtab_kib": float((live_ptst.get("summary") or {}).get("symbolTableKiB") or 0.0),
        "live_host_icmp_err_s": float((live_hier.get("summary") or {}).get("icmpInErrorsPerSec") or 0.0),
        "console_css_bytes": len(css),
        "console_js_bytes": len(js),
        "price_promise_ok": bool(price_promise.get("promise")),
        "rate_card_currency": str(rate_card.get("currency") or ""),
        "driver_kinds": len(driver_caps.get("kinds") or {}),
        "driver_available_kinds": sum(1 for v in (driver_caps.get("kinds") or {}).values() if v.get("available")),
        "sync_driver": str(sync_status.get("driver") or ""),
        "drift_in_sync": bool(drift_status.get("in_sync")),
        "golden_image_manifests": int(image_manifests.get("count") or 0),
        "ai_openai_models": len(ai_openai_models.get("data") or []),
        "ai_usage_has_eur": "total_cost_eur" in ai_usage,
        "catalog_packages_ok": isinstance(catalog_packages.get("items"), list),
        "catalog_modules_count": len(catalog_module_slugs),
        "catalog_modules_parity": {"qdrant", "ferretdb", "runner-broker"}.issubset(catalog_module_slugs),
        "rag_documents_ok": isinstance(rag_docs.get("items"), list),
        "focus_columns": len(focus_export.get("columns") or []),
        "ai_deploy_manifests": len(ai_deploy_preview.get("manifests") or []),
        "ai_training_manifests": len(ai_train_preview.get("manifests") or []),
        "vmware_plan_vms": len(vmware_preview.get("vms") or []),
        "ws_query_ticket_refused": ws_query_ticket_refused,
    }
    assert checks["health_ok"]
    assert checks["openapi_paths"] >= 1050
    assert checks["help_articles"] >= 30
    assert checks["marketplace_apps"] >= 8
    assert checks["price_promise_ok"]
    assert checks["rate_card_currency"] != ""
    assert checks["driver_kinds"] >= 19
    assert checks["sync_driver"] in ("kubectl", "memory")
    assert checks["golden_image_manifests"] >= 8
    assert checks["ai_openai_models"] >= 4
    assert checks["ai_usage_has_eur"]
    assert checks["catalog_packages_ok"]
    assert checks["catalog_modules_count"] >= 42
    assert checks["catalog_modules_parity"]
    assert checks["rag_documents_ok"]
    assert checks["focus_columns"] >= 5
    assert checks["ai_deploy_manifests"] == 2
    assert checks["ai_training_manifests"] == 3
    assert checks["vmware_plan_vms"] == 1
    assert checks["ws_query_ticket_refused"]
    assert checks["oscal_has_ssp"]
    assert checks["vanta_controls"] >= 27
    assert checks["live_backends_healthy"] >= 1
    assert checks["live_apps_360"] >= 1
    assert checks["live_topology_nodes"] >= 1
    assert checks["live_preflight_total"] >= 5
    assert len(checks["live_audit_pack_sha"]) == 12
    assert checks["live_drain_verdict"] != ""
    assert checks["live_dora_tier"] in ("Elite", "High", "Medium", "Low")
    return checks


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", help="Direct base URL (e.g. http://127.0.0.1:8090)")
    parser.add_argument("--namespace", default="infra")
    parser.add_argument("--deployment", default="cloud-control-plane")
    parser.add_argument("--email", default="probe@swirl.local")
    parser.add_argument("--groups", default="platform-admins")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    if args.url:
        result = _verify_http(args.url, actor_email=args.email, actor_groups=args.groups)
    else:
        script_src = Path(__file__).read_text(encoding="utf-8")
        try:
            proc = subprocess.run(
                [
                    "kubectl", "--request-timeout=30s", "-n", args.namespace, "exec", "-i", f"deploy/{args.deployment}",
                    "--", "python3", "-", "--url", "http://127.0.0.1:8090",
                    "--email", args.email, "--groups", args.groups, "--json",
                ],
                input=script_src,
                capture_output=True, text=True, check=False, timeout=300,
            )
        except subprocess.TimeoutExpired:
            sys.stderr.write("Live console verification timed out after 300s\n")
            return 1
        if proc.returncode != 0:
            sys.stderr.write(proc.stderr or proc.stdout)
            return proc.returncode
        try:
            result = json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            sys.stderr.write(f"Live console verification returned invalid JSON: {exc}\n")
            return 1

    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(
            f"[PASS] Live Swirl Cloud Console verified: {result['openapi_paths']} OpenAPI paths, "
            f"{result['live_backends_healthy']}/{result['live_backends_configured']} live backends, "
            f"{result['live_apps_360']} live apps360 ({result['live_env_families']} families), "
            f"DR={result['live_dr_score']}/100, triage={result['live_triage_score']}/100, "
            f"preflight={result['live_preflight_passed']}/{result['live_preflight_total']}, "
            f"topo={result['live_topology_nodes']} nodes, rules={result['live_alert_rules']}, "
            f"DORA={result['live_dora_tier']}, sov={result['live_sovereignty_grade']}({result['live_sovereignty_score']}), netpol={result['live_netpol_ingress_pct']}%, mesh={result['live_mesh_health_pct']}%, audit={result['live_audit_pack_sha']}, "
            f"{result['help_articles']} offline docs, Argo CD apps={result['argocd_apps']}, "
            f"console.js={result['console_js_bytes']}B"
        )
    return 0


if __name__ == "__main__":
    from pathlib import Path  # noqa: PLC0415
    sys.exit(main())
