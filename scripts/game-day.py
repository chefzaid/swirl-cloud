#!/usr/bin/env python3
"""Game day: recorded resilience drills outside production.

  game-day.py [--scenario pod-loss|dns-failure|node-loss|storage-degradation]
              [--namespace apps-int] [--timeout 300] [--plan] [--record]
              [--force] [--disposable-host] [--node NODE] [--volume VOLUME]

Scenarios:
  pod-loss (default)    For each Deployment in --namespace, deletes one ready
                        pod and measures recovery time while probing public
                        endpoints. Refuses prod and reserved namespaces.
  dns-failure           Restarts CoreDNS in kube-system (requires
                        --disposable-host unless --plan) and verifies DNS and
                        endpoint recovery.
  node-loss             Cordons and drains one non-control-plane worker node
                        (requires --disposable-host unless --plan), verifies
                        workloads recover, and uncordons the node in finally.
  storage-degradation   Deletes one running Longhorn replica of a multi-replica
                        healthy volume (requires --disposable-host unless
                        --plan) and times rebuild back to healthy.

With --plan, runs preflight safety checks and prints the exact drill plan
without mutating cluster resources. With --record, stores results in the
platform-reports index (kind: game_day) and records the control-calendar duty
when the drill passes.
"""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import threading
import time
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, Request, build_opener

sys.path.insert(0, str(Path(__file__).resolve().parent / "lib"))
from k8s_cli import kubectl_json as _k8s_kubectl_json  # noqa: E402
from cloud_validation import DNS_LABEL_RE as NS_RE  # noqa: E402
from elastic_shell import ES_CURL  # noqa: E402


SCENARIOS = ("pod-loss", "dns-failure", "node-loss", "storage-degradation")
DISPOSABLE_ONLY_SCENARIOS = frozenset({"dns-failure", "node-loss", "storage-degradation"})


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *_args):
        return None


def kubectl_json(*args):
    return _k8s_kubectl_json(*args, request_timeout="30s", timeout=60)


def probe(url):
    try:
        with build_opener(NoRedirect()).open(Request(url, headers={"User-Agent": "swirl-cloud-game-day"}), timeout=5) as response:
            return response.status < 500
    except HTTPError as error:
        with error:
            return error.code < 500
    except OSError:  # URLError and TimeoutError included.
        return False


RESERVED_NAMESPACES = frozenset({
    "infra",
    "kube-system",
    "kube-public",
    "kube-node-lease",
    "longhorn-system",
    "cnpg-system",
    "host-agents",
})
NAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?\Z")


def _validate_game_day_args(args):
    if not NS_RE.fullmatch(str(args.namespace or "")):
        raise SystemExit(f"Invalid namespace {args.namespace!r}")
    if args.namespace in RESERVED_NAMESPACES:
        raise SystemExit(f"Refusing {args.namespace}: reserved platform/system namespace cannot be targeted by game days.")
    if isinstance(args.timeout, bool) or int(args.timeout) <= 0:
        raise SystemExit(f"Invalid --timeout {args.timeout!r}: must be a positive integer")
    if args.scenario in DISPOSABLE_ONLY_SCENARIOS and not args.plan and not args.disposable_host:
        raise SystemExit(
            f"Refusing --scenario {args.scenario}: cluster-wide disruption requires --disposable-host "
            "(or pass --plan to preview safely)."
        )
    if args.node and not NAME_RE.fullmatch(args.node):
        raise SystemExit(f"Invalid --node {args.node!r}")
    if args.volume and not NAME_RE.fullmatch(args.volume):
        raise SystemExit(f"Invalid --volume {args.volume!r}")


def refuse_production(args):
    _validate_game_day_args(args)
    labels = kubectl_json("get", "namespace", args.namespace)["metadata"].get("labels", {})
    environment = labels.get("swirl-cloud.io/application-environment")
    if environment == "prod" or (environment is None and not args.force):
        raise SystemExit(f"Refusing {args.namespace}: environment is {environment or 'unlabelled'}; game days run outside prod.")


def drill(args, deployment):
    """Delete one running pod of the Deployment and time its recovery."""
    name = deployment["metadata"]["name"]
    selector = ",".join(f"{k}={v}" for k, v in deployment["spec"]["selector"].get("matchLabels", {}).items())
    pods = [p for p in kubectl_json("get", "pods", "-n", args.namespace, "-l", selector)["items"]
            if p["status"].get("phase") == "Running"]
    if not pods:
        return {"deployment": name, "outcome": "skipped: no running pod"}
    victim = pods[0]["metadata"]["name"]
    if args.plan:
        print(f"[PLAN] Would delete {args.namespace}/{victim} and wait for deployment/{name} (timeout {args.timeout}s)")
        return {"deployment": name, "pod": victim, "outcome": "planned"}
    print(f"Deleting {args.namespace}/{victim} ...", flush=True)
    begin = time.monotonic()
    subprocess.run(
        ["kubectl", "-n", args.namespace, "delete", "pod", victim, "--wait=false"],
        capture_output=True, check=True, stdin=subprocess.DEVNULL, timeout=60,
    )
    time.sleep(2)
    wait = subprocess.run(
        ["kubectl", "-n", args.namespace, "rollout", "status", f"deployment/{name}", f"--timeout={args.timeout}s"],
        capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=int(args.timeout) + 30,
    )
    seconds = round(time.monotonic() - begin, 1)
    outcome = "recovered" if wait.returncode == 0 else "not recovered"
    print(f"  {name}: {outcome} in {seconds} s", flush=True)
    return {"deployment": name, "pod": victim, "recovery_seconds": seconds, "outcome": outcome}


def drill_dns_failure(args):
    """Restart CoreDNS on a disposable host and measure DNS recovery."""
    deploy = kubectl_json("get", "deployment", "-n", "kube-system", "coredns")
    replicas = int(deploy.get("spec", {}).get("replicas", 0) or 0)
    if replicas < 1:
        raise SystemExit("Refusing dns-failure: kube-system/deployment/coredns has 0 replicas.")
    pods = [p for p in kubectl_json("get", "pods", "-n", "kube-system", "-l", "k8s-app=kube-dns")["items"]
            if p.get("status", {}).get("phase") == "Running"]
    if not pods:
        raise SystemExit("Refusing dns-failure: no running CoreDNS pod found in kube-system.")
    victim = pods[0]["metadata"]["name"]
    if args.plan:
        print(f"[PLAN] Would delete kube-system/{victim} (coredns replicas={replicas}) and wait for rollout recovery "
              f"(timeout {args.timeout}s)")
        return [{"deployment": "kube-system/coredns", "pod": victim, "replicas": replicas, "outcome": "planned"}]
    print(f"Deleting kube-system/{victim} (coredns replicas={replicas}) ...", flush=True)
    begin = time.monotonic()
    subprocess.run(
        ["kubectl", "-n", "kube-system", "delete", "pod", victim, "--wait=false"],
        capture_output=True, check=True, stdin=subprocess.DEVNULL, timeout=60,
    )
    time.sleep(2)
    wait = subprocess.run(
        ["kubectl", "-n", "kube-system", "rollout", "status", "deployment/coredns", f"--timeout={args.timeout}s"],
        capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=int(args.timeout) + 30,
    )
    seconds = round(time.monotonic() - begin, 1)
    outcome = "recovered" if wait.returncode == 0 else "not recovered"
    print(f"  kube-system/coredns: {outcome} in {seconds} s", flush=True)
    return [{"deployment": "kube-system/coredns", "pod": victim, "recovery_seconds": seconds, "outcome": outcome}]


def _is_control_plane(node):
    labels = node.get("metadata", {}).get("labels", {})
    return "node-role.kubernetes.io/control-plane" in labels or "node-role.kubernetes.io/master" in labels


def _is_node_ready(node):
    return any(c.get("type") == "Ready" and c.get("status") == "True"
               for c in node.get("status", {}).get("conditions", []))


def _select_worker_node_for_drain(args) -> str:
    nodes = kubectl_json("get", "nodes")["items"]
    if len(nodes) < 2:
        raise SystemExit("Refusing node-loss: cluster has fewer than 2 nodes; node-loss requires a multi-node disposable cluster.")
    workers = [n for n in nodes if not _is_control_plane(n) and _is_node_ready(n)]
    if args.node:
        match = [n for n in nodes if n["metadata"]["name"] == args.node]
        if not match:
            raise SystemExit(f"Refusing node-loss: node {args.node!r} not found.")
        if _is_control_plane(match[0]):
            raise SystemExit(f"Refusing node-loss: {args.node} is a control-plane node; only worker nodes may be drained.")
        return match[0]["metadata"]["name"]
    if not workers:
        raise SystemExit("Refusing node-loss: no Ready non-control-plane worker node found.")
    return min(n["metadata"]["name"] for n in workers)


def drill_node_loss(args):
    """Cordon and drain a non-control-plane worker on a disposable cluster, then uncordon."""
    target = _select_worker_node_for_drain(args)
    deployments = [d["metadata"]["name"] for d in kubectl_json("get", "deployments", "-n", args.namespace)["items"]]
    if args.plan:
        print(f"[PLAN] Would cordon & drain worker node {target}, verify {len(deployments)} deployment(s) in "
              f"{args.namespace}, and uncordon {target} (timeout {args.timeout}s)")
        return [{"node": target, "deployments": deployments, "outcome": "planned"}]
    print(f"Draining worker node {target} ...", flush=True)
    begin = time.monotonic()
    recovered = True
    try:
        drain = subprocess.run(
            ["kubectl", "drain", target, "--ignore-daemonsets", "--delete-emptydir-data", "--force",
             f"--timeout={args.timeout}s"],
            capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=int(args.timeout) + 60,
        )
        if drain.returncode != 0:
            recovered = False
        for dep in deployments:
            wait = subprocess.run(
                ["kubectl", "-n", args.namespace, "rollout", "status", f"deployment/{dep}", f"--timeout={args.timeout}s"],
                capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=int(args.timeout) + 30,
            )
            if wait.returncode != 0:
                recovered = False
    finally:
        subprocess.run(
            ["kubectl", "uncordon", target],
            capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=60,
        )
    seconds = round(time.monotonic() - begin, 1)
    outcome = "recovered" if recovered else "not recovered"
    print(f"  node {target}: {outcome} in {seconds} s (uncordoned)", flush=True)
    return [{"node": target, "recovery_seconds": seconds, "outcome": outcome}]


def _select_storage_degradation_volume(requested_volume):
    volumes = kubectl_json("get", "volumes.longhorn.io", "-n", "longhorn-system").get("items", [])
    candidates = [
        v for v in volumes
        if int(v.get("spec", {}).get("numberOfReplicas", 0) or 0) >= 2
        and v.get("status", {}).get("robustness") == "healthy"
        and v.get("status", {}).get("state") == "attached"
    ]
    if requested_volume:
        selected = [v for v in candidates if v["metadata"]["name"] == requested_volume]
        if not selected:
            raise SystemExit(
                f"Refusing storage-degradation: volume {requested_volume!r} is not an attached healthy multi-replica Longhorn volume."
            )
        return selected[0]
    if not candidates:
        raise SystemExit(
            "Refusing storage-degradation: no attached healthy multi-replica (replicas >= 2) Longhorn volume found."
        )
    return min(candidates, key=lambda v: v["metadata"]["name"])


def _wait_for_replica_rebuild(vol_name, victim, deadline):
    while time.monotonic() < deadline:
        time.sleep(5)
        vol = kubectl_json("get", "volumes.longhorn.io", "-n", "longhorn-system", vol_name)
        live_replicas = [
            r for r in kubectl_json("get", "replicas.longhorn.io", "-n", "longhorn-system").get("items", [])
            if r.get("spec", {}).get("volumeName") == vol_name
            and r["metadata"]["name"] != victim
            and r.get("status", {}).get("currentState") == "running"
        ]
        if vol.get("status", {}).get("robustness") == "healthy" and len(live_replicas) >= 2:
            return True
    return False


def drill_storage_degradation(args):
    """Delete one running Longhorn replica of a multi-replica healthy volume and time rebuild."""
    target = _select_storage_degradation_volume(args.volume)
    vol_name = target["metadata"]["name"]
    replicas = [
        r for r in kubectl_json("get", "replicas.longhorn.io", "-n", "longhorn-system").get("items", [])
        if r.get("spec", {}).get("volumeName") == vol_name and r.get("status", {}).get("currentState") == "running"
    ]
    if len(replicas) < 2:
        raise SystemExit(f"Refusing storage-degradation: volume {vol_name} has fewer than 2 running replicas.")
    victim = min(r["metadata"]["name"] for r in replicas)
    if args.plan:
        print(f"[PLAN] Would delete Longhorn replica {victim} of volume {vol_name} ({len(replicas)} running replicas) "
              f"and wait for robustness=healthy (timeout {args.timeout}s)")
        return [{"volume": vol_name, "replica": victim, "replicas": len(replicas), "outcome": "planned"}]
    print(f"Deleting Longhorn replica {victim} of volume {vol_name} ...", flush=True)
    begin = time.monotonic()
    subprocess.run(
        ["kubectl", "-n", "longhorn-system", "delete", "replicas.longhorn.io", victim],
        capture_output=True, check=True, stdin=subprocess.DEVNULL, timeout=60,
    )
    rebuilt = _wait_for_replica_rebuild(vol_name, victim, begin + int(args.timeout))
    seconds = round(time.monotonic() - begin, 1)
    outcome = "recovered" if rebuilt else "not recovered"
    print(f"  volume {vol_name}: {outcome} in {seconds} s", flush=True)
    return [{"volume": vol_name, "replica": victim, "recovery_seconds": seconds, "outcome": outcome}]


def record_drill(args, summary, started):
    """Store the drill in the platform reports and, if it passed, in the control calendar."""
    results, availability = summary["results"], summary["endpoint_availability"]
    document = {**summary, "ratio": availability, "scope": args.scenario,
                "value": max((r.get("recovery_seconds", 0) for r in results), default=0)}
    index = f"platform-reports-{started:%Y.%m}"
    script = ES_CURL + ('es_curl -sS -X POST -H "Content-Type: application/json" '
              f'--data-binary @- "localhost:9200/{index}/_doc"')
    stored = subprocess.run(
        ["kubectl", "-n", "infra", "exec", "-i", "deploy/elasticsearch", "--", "sh", "-c", script],
        input=json.dumps(document), capture_output=True, text=True, timeout=60,
    )
    print("Recorded in the platform reports." if '"result":"created"' in stored.stdout else f"Not recorded: {stored.stdout[:200]}")
    if summary["passed"]:
        import duties
        try:
            duties.record("game-day", f"{args.scenario} drill in {args.namespace}")
        except (RuntimeError, ValueError) as error:
            print(f"[WARN] Not recorded in the control calendar: {error}", file=sys.stderr)


def _build_game_day_parser():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--scenario", choices=SCENARIOS, default="pod-loss", help="resilience drill scenario")
    parser.add_argument("--namespace", default=os.environ.get("GAME_DAY_NAMESPACE") or "apps-int")
    parser.add_argument("--timeout", type=int, default=int(os.environ.get("GAME_DAY_TIMEOUT") or "300"),
                        help="seconds to wait for each recovery")
    parser.add_argument("--plan", action="store_true", help="preview safety checks and actions without changing anything")
    parser.add_argument("--record", action="store_true", help="store the results in the platform reports")
    parser.add_argument("--force", action="store_true", help="allow a namespace without an environment label")
    parser.add_argument("--disposable-host", action="store_true",
                        help="acknowledge cluster-wide disruption on a disposable host (required for dns-failure, node-loss, storage-degradation)")
    parser.add_argument("--node", default="", help="worker node name for --scenario node-loss")
    parser.add_argument("--volume", default="", help="Longhorn volume name for --scenario storage-degradation")
    return parser


def _run_game_day_scenario(args):
    if args.scenario == "pod-loss":
        return [drill(args, deployment) for deployment in kubectl_json("get", "deployments", "-n", args.namespace)["items"]]
    if args.scenario == "dns-failure":
        return drill_dns_failure(args)
    if args.scenario == "node-loss":
        return drill_node_loss(args)
    return drill_storage_degradation(args)


def _finalize_game_day(args, hosts, samples, results, started) -> int:
    availability = sum(samples) / len(samples) if samples else None
    summary = {"@timestamp": started.isoformat(), "kind": "game_day", "namespace": args.namespace, "scenario": args.scenario,
               "endpoints": hosts, "endpoint_availability": availability, "results": results,
               "passed": all(r["outcome"] != "not recovered" for r in results)}
    print(f"\nEndpoint availability during the drill: "
          f"{'n/a' if availability is None else f'{availability:.1%}'} over {len(samples)} probes of {', '.join(hosts) or 'no endpoint'}")
    print("Drill passed." if summary["passed"] else "Drill FAILED: a target did not recover in time.")
    if args.record:
        record_drill(args, summary, started)
    return 0 if summary["passed"] else 1


def main():
    args = _build_game_day_parser().parse_args()
    refuse_production(args)
    hosts = sorted({rule["host"] for ingress in kubectl_json("get", "ingress", "-n", args.namespace)["items"]
                    for rule in ingress["spec"].get("rules", []) if rule.get("host")})
    started = datetime.now(timezone.utc).replace(microsecond=0)
    samples, stop = [], threading.Event()

    def watch():
        while not stop.is_set():
            samples.extend(probe(f"https://{host}/") for host in hosts)
            stop.wait(3)

    watcher = None
    if not args.plan:
        watcher = threading.Thread(target=watch, daemon=True)
        watcher.start()
    try:
        results = _run_game_day_scenario(args)
        if not args.plan:
            time.sleep(6)
    finally:
        if watcher is not None:
            stop.set()
            watcher.join()
    if args.plan:
        print(f"Plan ready for scenario={args.scenario} in {args.namespace} (endpoints: {', '.join(hosts) or 'none'}). No changes made.")
        return 0
    return _finalize_game_day(args, hosts, samples, results, started)


if __name__ == "__main__":
    sys.exit(main())
