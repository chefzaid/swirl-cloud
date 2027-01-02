#!/usr/bin/env python3
"""Open-weight AI model catalogue validator and air-gapped inference manifest renderer (TODO §58)."""

import gzip
import json
from pathlib import Path

try:
    import yaml
except ImportError:
    yaml = None

import cloud_validation as cv

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_AI_MODELS_PATH = ROOT / "config/ai-models.yaml"
SHA256_RE = cv.SHA256_RE
DNS_LABEL_RE = cv.DNS_LABEL_RE
NON_COMMERCIAL_LICENCE_TOKENS = ("-NC", "NONCOMMERCIAL", "NON-COMMERCIAL")

REQUIRED_FIELDS = (
    "id", "displayName", "publisher", "jurisdiction", "licence",
    "commercialUseAllowed", "parametersBillions", "languages",
    "intendedUse", "quantizations", "aiAct",
)


class ModelPolicyError(ValueError):
    """Raised when a model catalogue entry or deployment request violates policy."""


def _load_file(path):
    p = Path(path)
    if p.suffix.lower() == ".gz":
        with gzip.open(p, "rt", encoding="utf-8") as fh:
            raw = fh.read()
        return json.loads(raw) if p.name.lower().endswith(".json.gz") or yaml is None else yaml.safe_load(raw)
    raw = p.read_text(encoding="utf-8")
    if p.suffix.lower() == ".json" or yaml is None:
        return json.loads(raw)
    return yaml.safe_load(raw)


def _validate_model_quantizations(mid, quants):
    if not isinstance(quants, dict) or not quants:
        raise ModelPolicyError(f"Model {mid!r} must declare at least one quantization")
    for qname, qcfg in quants.items():
        if not isinstance(qcfg, dict):
            raise ModelPolicyError(f"Model {mid!r} quantization {qname!r} must be a mapping")
        vram = qcfg.get("vramGiB", 0)
        if isinstance(vram, bool) or not isinstance(vram, int) or vram <= 0:
            raise ModelPolicyError(f"Model {mid!r} quantization {qname!r} must have positive integer vramGiB")
        if not SHA256_RE.fullmatch(str(qcfg.get("sha256") or "")):
            raise ModelPolicyError(f"Model {mid!r} quantization {qname!r} must declare a 64-hex sha256 digest")


def _validate_ai_act_block(mid, ai_act):
    if not isinstance(ai_act, dict):
        raise ModelPolicyError(f"Model {mid!r} aiAct block must be a mapping")
    for sub in ("riskTier", "gpaiTransparencyReady", "trainingDataSummaryRef"):
        if sub not in ai_act:
            raise ModelPolicyError(f"Model {mid!r} aiAct block missing {sub!r}")


def validate_model_entry(entry):
    if not isinstance(entry, dict):
        raise ModelPolicyError("Model entry must be a mapping")
    mid = str(entry.get("id") or "<unnamed>")
    for key in REQUIRED_FIELDS:
        if key not in entry:
            raise ModelPolicyError(f"Model {mid!r} missing required field {key!r}")
    if not isinstance(entry["commercialUseAllowed"], bool):
        raise ModelPolicyError(f"Model {mid!r} commercialUseAllowed must be boolean")

    # Guard against accidental mislabelling of NC licences as commercially usable.
    lic_upper = str(entry["licence"]).upper()
    if entry["commercialUseAllowed"] and any(tok in lic_upper for tok in NON_COMMERCIAL_LICENCE_TOKENS):
        raise ModelPolicyError(
            f"Model {mid!r} has non-commercial licence {entry['licence']!r} but sets commercialUseAllowed=true"
        )

    _validate_model_quantizations(mid, entry["quantizations"])
    _validate_ai_act_block(mid, entry["aiAct"])
    return entry


def load_and_validate_models(path=DEFAULT_AI_MODELS_PATH):
    data = _load_file(path)
    if not isinstance(data, dict) or data.get("schemaVersion") != 1:
        raise ModelPolicyError(f"Invalid AI model catalogue schema in {path}")
    models = data.get("models")
    if not isinstance(models, list) or not models:
        raise ModelPolicyError("AI model catalogue must contain a non-empty 'models' list")
    seen = set()
    out = {}
    for entry in models:
        m = validate_model_entry(entry)
        if m["id"] in seen:
            raise ModelPolicyError(f"Duplicate model id {m['id']!r}")
        seen.add(m["id"])
        out[m["id"]] = m
    return out


def _validate_airgap_mirror_uri(model_id, quantization, air_gapped, local_mirror_s3_uri):
    mirror_uri = local_mirror_s3_uri or f"s3://platform-models/{model_id}/{quantization}"
    if not isinstance(mirror_uri, str) or any(ch.isspace() or ord(ch) < 32 for ch in mirror_uri):
        raise ModelPolicyError(f"Invalid local_mirror_s3_uri {mirror_uri!r}")
    if air_gapped:
        if not mirror_uri.startswith("s3://") or not mirror_uri[5:].split("/", 1)[0]:
            raise ModelPolicyError("Air-gapped serving requires an internal s3://<bucket>/... mirror URI (no external download)")
        if any(seg == ".." for seg in mirror_uri[5:].split("/")):
            raise ModelPolicyError(f"Path traversal forbidden in local_mirror_s3_uri {mirror_uri!r}")
    return mirror_uri


def _validate_model_vram(model_id: str, quantization: str, qcfg: dict, available_vram_gib) -> None:
    if available_vram_gib is None:
        return
    if isinstance(available_vram_gib, bool) or not isinstance(available_vram_gib, int) or available_vram_gib < 0:
        raise ModelPolicyError(f"Invalid available_vram_gib {available_vram_gib!r}")
    if int(qcfg["vramGiB"]) > available_vram_gib:
        raise ModelPolicyError(
            f"Model {model_id!r} ({quantization}) requires {qcfg['vramGiB']} GiB VRAM "
            f"but host offers {available_vram_gib} GiB"
        )


def _validate_model_selection(model_id, catalogue, allowed_models, commercial_project, quantization):
    if model_id not in catalogue:
        raise ModelPolicyError(f"Model {model_id!r} is not in the approved catalogue")
    if allowed_models is not None:
        if isinstance(allowed_models, (str, bytes)) or not isinstance(allowed_models, (list, tuple, set)):
            raise ModelPolicyError("allowed_models must be a list or set of model IDs")
        if model_id not in set(allowed_models):
            raise ModelPolicyError(f"Model {model_id!r} is not enabled by installation/client allowlist")
    model = catalogue[model_id]
    if commercial_project and not model["commercialUseAllowed"]:
        raise ModelPolicyError(f"Refusing model {model_id!r} ({model['licence']}) in a commercial project")
    if quantization not in model["quantizations"]:
        raise ModelPolicyError(
            f"Quantization {quantization!r} unavailable for {model_id!r}; choose from {sorted(model['quantizations'])}"
        )
    return model, model["quantizations"][quantization]


def _validate_airgap_model_request(
    model_id,
    *,
    org_id,
    project_id,
    quantization,
    commercial_project,
    allowed_models,
    available_vram_gib,
    air_gapped,
    local_mirror_s3_uri,
    path,
):
    for field, val in (("org_id", org_id), ("project_id", project_id)):
        if not isinstance(val, str) or not DNS_LABEL_RE.fullmatch(val):
            raise ModelPolicyError(f"Invalid {field} {val!r}: must be a DNS-1123 label")
    if not isinstance(commercial_project, bool) or not isinstance(air_gapped, bool):
        raise ModelPolicyError("commercial_project and air_gapped must be booleans")
    catalogue = load_and_validate_models(path)
    model, qcfg = _validate_model_selection(model_id, catalogue, allowed_models, commercial_project, quantization)
    _validate_model_vram(model_id, quantization, qcfg, available_vram_gib)
    mirror_uri = _validate_airgap_mirror_uri(model_id, quantization, air_gapped, local_mirror_s3_uri)
    return model, qcfg, mirror_uri


def _build_inference_deployment(safe_name, ns, labels, model, qcfg, mirror_uri):
    return {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {
            "name": safe_name,
            "namespace": ns,
            "labels": labels,
            "annotations": {
                "swirl.cloud/model-licence": model["licence"],
                "swirl.cloud/model-sha256": qcfg["sha256"],
                "swirl.cloud/ai-act-risk-tier": model["aiAct"]["riskTier"],
            },
        },
        "spec": {
            "replicas": 1,
            "selector": {"matchLabels": {"app.kubernetes.io/name": safe_name}},
            "template": {
                "metadata": {"labels": labels},
                "spec": {
                    "hostUsers": False,
                    "automountServiceAccountToken": False,
                    "securityContext": {
                        "runAsNonRoot": True,
                        "runAsUser": 10001,
                        "runAsGroup": 10001,
                        "seccompProfile": {"type": "RuntimeDefault"},
                    },
                    "containers": [
                        {
                            "name": "inference",
                            "image": "registry.internal/swirl-cloud/vllm-openai:0.7.3",
                            "env": [
                                {"name": "HF_HUB_OFFLINE", "value": "1"},
                                {"name": "TRANSFORMERS_OFFLINE", "value": "1"},
                                {"name": "SWIRL_MODEL_MIRROR_URI", "value": mirror_uri},
                                {"name": "SWIRL_MODEL_EXPECTED_SHA256", "value": qcfg["sha256"]},
                            ],
                            "ports": [{"name": "http", "containerPort": 8000}],
                            "resources": {
                                "limits": {"nvidia.com/gpu": 1},
                            },
                            "securityContext": {
                                "allowPrivilegeEscalation": False,
                                "readOnlyRootFilesystem": True,
                                "capabilities": {"drop": ["ALL"]},
                            },
                        }
                    ],
                },
            },
        },
    }


def _build_airgap_network_policy(safe_name, ns, labels):
    return {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": f"{safe_name}-airgap", "namespace": ns, "labels": labels},
        "spec": {
            "podSelector": {"matchLabels": {"app.kubernetes.io/name": safe_name}},
            "policyTypes": ["Ingress", "Egress"],
            "ingress": [
                {"from": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": ns}}}],
                 "ports": [{"protocol": "TCP", "port": 8000}]}
            ],
            # Strictly internal S3 mirror + DNS only; zero external internet egress.
            "egress": [
                {"to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}}}],
                 "ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}]},
                {"to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "infra"}}}],
                 "ports": [{"protocol": "TCP", "port": 9000}]},
            ],
        },
    }


def render_airgapped_model_deployment(
    model_id,
    *,
    org_id,
    project_id,
    quantization="q4_k_m",
    commercial_project=True,
    allowed_models=None,
    available_vram_gib=None,
    air_gapped=True,
    local_mirror_s3_uri=None,
    path=DEFAULT_AI_MODELS_PATH,
):
    """Validate licence, allowlist, VRAM and air-gap constraints, then render serving manifests."""
    model, qcfg, mirror_uri = _validate_airgap_model_request(
        model_id,
        org_id=org_id,
        project_id=project_id,
        quantization=quantization,
        commercial_project=commercial_project,
        allowed_models=allowed_models,
        available_vram_gib=available_vram_gib,
        air_gapped=air_gapped,
        local_mirror_s3_uri=local_mirror_s3_uri,
        path=path,
    )
    ns = f"tenant-{org_id}-{project_id}"
    safe_name = f"llm-{model_id}".replace(".", "-")[:52].rstrip("-")
    labels = {
        "app.kubernetes.io/name": safe_name,
        "app.kubernetes.io/managed-by": "swirl-cloud-control-plane",
        "swirl.cloud/model-id": model_id,
        "swirl.cloud/quantization": quantization,
        "swirl.cloud/air-gapped": str(air_gapped).lower(),
    }
    return [
        _build_inference_deployment(safe_name, ns, labels, model, qcfg, mirror_uri),
        _build_airgap_network_policy(safe_name, ns, labels),
    ]
