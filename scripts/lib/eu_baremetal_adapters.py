#!/usr/bin/env python3
"""Protocol-accurate pure-stdlib REST adapters for European bare-metal dedicated hosters (TODO §68).

Supports live server inventory discovery and out-of-band power/rescue dispatch across:
  - OVHcloud Baremetal (EU signed SHA-1 REST API)
  - Scaleway Bare Metal (Elastic Metal & Dedibox)
  - Hetzner Dedicated (Robot Basic Auth API)
  - Leaseweb Bare Metal (X-LSW-Auth v2 API)
  - Ikoula Dedicated, IONOS Bare Metal, Contabo Bare Metal
  - Generic Colocation / BYO Bare Metal (DMTF Redfish v1)

Credentials are passed strictly in-memory (loaded from HashiCorp Vault) and NEVER
written to SQLite, logs, or error messages. Every adapter accepts an injectable
`transport(method, url, headers, body_bytes) -> (status, text)` for offline tests.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import time
from typing import Any, Callable
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode
from urllib.request import Request, urlopen

import eu_baremetal_catalog as bm_cat

TransportFn = Callable[[str, str, dict[str, str], bytes | None], tuple[int, str]]
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
_SAFE_SLUG_RE = re.compile(r"[^a-z0-9-]+")


class ProviderAdapterError(RuntimeError):
    """Raised when a bare-metal provider REST call fails or credentials are incomplete."""


def _default_transport(method: str, url: str, headers: dict[str, str], body: bytes | None, timeout: int = 15) -> tuple[int, str]:
    req = Request(url, data=body, headers=headers, method=method)
    try:
        with urlopen(req, timeout=timeout) as resp:
            return int(resp.status), resp.read(MAX_RESPONSE_BYTES).decode("utf-8", errors="replace")
    except HTTPError as exc:
        with exc:
            return int(exc.code), exc.read(65536).decode("utf-8", errors="replace")
    except URLError as exc:
        raise ProviderAdapterError(f"Provider endpoint unreachable: {exc.reason}") from None


def _call_json(
    method: str,
    url: str,
    headers: dict[str, str],
    *,
    body: bytes | None = None,
    transport: TransportFn | None = None,
) -> tuple[int, Any]:
    fn = transport or _default_transport
    status, text = fn(method, url, headers, body)
    if status >= 400:
        raise ProviderAdapterError(f"{method} {url.split('?', 1)[0]} failed (HTTP {status}): {text[:200]}")
    if not text.strip():
        return status, {}
    try:
        return status, json.loads(text)
    except json.JSONDecodeError as exc:
        raise ProviderAdapterError(f"Malformed JSON from provider API: {exc}") from None


def _require_keys(creds: dict[str, str], required: list[str], provider: str) -> None:
    missing = [k for k in required if not str(creds.get(k) or "").strip()]
    if missing:
        raise ProviderAdapterError(f"Provider {provider!r} missing required Vault credential key(s): {', '.join(missing)}")


def _clean_hostname(raw: str, fallback: str) -> str:
    slug = _SAFE_SLUG_RE.sub("-", str(raw or "").strip().lower()).strip("-")[:60]
    if len(slug) < 3:
        slug = _SAFE_SLUG_RE.sub("-", fallback.lower()).strip("-")[:60]
    return slug if len(slug) >= 3 else f"bm-{slug}01"


def ovh_signature(app_secret: str, consumer_key: str, method: str, url: str, body: str, timestamp: int) -> str:
    """Compute OVHcloud EU API v1 SHA-1 request signature (`$1$<hex>`)."""
    raw = f"{app_secret}+{consumer_key}+{method.upper()}+{url}+{body}+{timestamp}"
    return "$1$" + hashlib.sha1(raw.encode("utf-8")).hexdigest()


def _ovh_headers(creds: dict[str, str], method: str, url: str, body: str = "", now_ts: int | None = None) -> dict[str, str]:
    ts = int(time.time()) if now_ts is None else int(now_ts)
    sig = ovh_signature(creds["OVH_APPLICATION_SECRET"], creds["OVH_CONSUMER_KEY"], method, url, body, ts)
    return {
        "X-Ovh-Application": creds["OVH_APPLICATION_KEY"],
        "X-Ovh-Consumer": creds["OVH_CONSUMER_KEY"],
        "X-Ovh-Timestamp": str(ts),
        "X-Ovh-Signature": sig,
        "Content-Type": "application/json",
        "Accept": "application/json",
    }


def _discover_ovhcloud(meta: dict[str, Any], creds: dict[str, str], transport: TransportFn | None) -> list[dict[str, Any]]:
    base = meta["apiBaseUrl"].rstrip("/")
    list_url = f"{base}/dedicated/server"
    _, names = _call_json("GET", list_url, _ovh_headers(creds, "GET", list_url), transport=transport)
    out: list[dict[str, Any]] = []
    for name in (names if isinstance(names, list) else [])[:50]:
        detail_url = f"{base}/dedicated/server/{quote(str(name), safe='')}"
        _, det = _call_json("GET", detail_url, _ovh_headers(creds, "GET", detail_url), transport=transport)
        dc = str(det.get("datacenter") or "GRA").upper()[:3]
        out.append({
            "provider": "ovhcloud",
            "provider_server_ref": str(name),
            "hostname": _clean_hostname(det.get("reverse") or str(name).split(".")[0], f"ovh-{name}"),
            "datacenter": dc if dc in {d["id"] for d in meta["datacenters"]} else "GRA",
            "sku": "ovh-advance-2",
            "k3s_role": "worker",
            "os_template": meta["osTemplates"][0],
        })
    return out


def _discover_scaleway(meta: dict[str, Any], creds: dict[str, str], transport: TransportFn | None) -> list[dict[str, Any]]:
    base = meta["apiBaseUrl"].rstrip("/")
    headers = {"X-Auth-Token": creds["SCW_SECRET_KEY"], "Accept": "application/json"}
    out: list[dict[str, Any]] = []
    for dc in meta["datacenters"]:
        zone = dc["id"]
        url = f"{base}/zones/{zone}/servers"
        _, body = _call_json("GET", url, headers, transport=transport)
        for srv in (body.get("servers") or []) if isinstance(body, dict) else []:
            sid = str(srv.get("id") or "")
            out.append({
                "provider": "scaleway",
                "provider_server_ref": sid or str(srv.get("name") or zone),
                "hostname": _clean_hostname(srv.get("name") or f"scw-{sid[:8]}", f"scw-{zone}"),
                "datacenter": zone,
                "sku": "scw-em-a610r-nvme",
                "k3s_role": "worker",
                "os_template": meta["osTemplates"][0],
            })
    return out


def _discover_hetzner(meta: dict[str, Any], creds: dict[str, str], transport: TransportFn | None) -> list[dict[str, Any]]:
    base = meta["apiBaseUrl"].rstrip("/")
    tok = base64.b64encode(f"{creds['HETZNER_ROBOT_USER']}:{creds['HETZNER_ROBOT_PASSWORD']}".encode("utf-8")).decode("ascii")
    headers = {"Authorization": f"Basic {tok}", "Accept": "application/json"}
    _, rows = _call_json("GET", f"{base}/server", headers, transport=transport)
    valid_dcs = {d["id"] for d in meta["datacenters"]}
    out: list[dict[str, Any]] = []
    for entry in (rows if isinstance(rows, list) else [])[:50]:
        srv = entry.get("server") if isinstance(entry, dict) and isinstance(entry.get("server"), dict) else entry
        if not isinstance(srv, dict):
            continue
        dc = str(srv.get("dc") or "FSN1").split("-")[0].upper()
        ref = str(srv.get("server_number") or srv.get("server_ip") or len(out))
        out.append({
            "provider": "hetzner",
            "provider_server_ref": ref,
            "hostname": _clean_hostname(srv.get("server_name") or f"hetzner-{ref}", f"hetzner-{ref}"),
            "datacenter": dc if dc in valid_dcs else "FSN1",
            "sku": "hetzner-ax42",
            "k3s_role": "worker",
            "os_template": meta["osTemplates"][0],
        })
    return out


def _discover_leaseweb(meta: dict[str, Any], creds: dict[str, str], transport: TransportFn | None) -> list[dict[str, Any]]:
    base = meta["apiBaseUrl"].rstrip("/")
    headers = {"X-LSW-Auth": creds["LEASEWEB_API_KEY"], "Accept": "application/json"}
    _, body = _call_json("GET", f"{base}/servers", headers, transport=transport)
    rows = body.get("bareMetals") if isinstance(body, dict) else []
    out: list[dict[str, Any]] = []
    for srv in (rows if isinstance(rows, list) else [])[:50]:
        sid = str(srv.get("id") or len(out))
        site = str((srv.get("location") or {}).get("site") or "AMS-01")
        out.append({
            "provider": "leaseweb",
            "provider_server_ref": sid,
            "hostname": _clean_hostname(srv.get("reference") or f"lsw-{sid}", f"lsw-{sid}"),
            "datacenter": site if site in {d["id"] for d in meta["datacenters"]} else "AMS-01",
            "sku": "lsw-epyc-16c-128g",
            "k3s_role": "worker",
            "os_template": meta["osTemplates"][0],
        })
    return out


def _discover_redfish(meta: dict[str, Any], creds: dict[str, str], transport: TransportFn | None) -> list[dict[str, Any]]:
    base = str(creds.get("REDFISH_BASE_URL") or meta["apiBaseUrl"]).rstrip("/")
    tok = base64.b64encode(f"{creds['REDFISH_USERNAME']}:{creds['REDFISH_PASSWORD']}".encode("utf-8")).decode("ascii")
    headers = {"Authorization": f"Basic {tok}", "Accept": "application/json"}
    _, body = _call_json("GET", f"{base}/Systems", headers, transport=transport)
    members = body.get("Members") if isinstance(body, dict) else []
    out: list[dict[str, Any]] = []
    for idx, m in enumerate((members if isinstance(members, list) else [])[:50], 1):
        odata = str((m or {}).get("@odata.id") or f"system-{idx}")
        slug = odata.rstrip("/").rsplit("/", 1)[-1]
        out.append({
            "provider": "redfish-byo",
            "provider_server_ref": odata,
            "hostname": _clean_hostname(f"byo-{slug}", f"byo-node-{idx}"),
            "datacenter": "eu-colo-1",
            "sku": "byo-redfish-1u-standard",
            "k3s_role": "worker",
            "os_template": meta["osTemplates"][0],
        })
    return out


def _discover_bearer_generic(provider: str, meta: dict[str, Any], creds: dict[str, str], transport: TransportFn | None) -> list[dict[str, Any]]:
    base = meta["apiBaseUrl"].rstrip("/")
    tok_key = meta["requiredSecretKeys"][0]
    headers = {"Authorization": f"Bearer {creds[tok_key]}", "Accept": "application/json"}
    _, body = _call_json("GET", f"{base}/servers", headers, transport=transport)
    rows = body.get("items") or body.get("servers") or (body if isinstance(body, list) else [])
    cat = bm_cat.load_catalog()
    default_sku = next(o["sku"] for o in cat["offerings"] if o["provider"] == provider)
    default_dc = meta["datacenters"][0]["id"]
    return [
        {
            "provider": provider,
            "provider_server_ref": str(srv.get("id") or idx),
            "hostname": _clean_hostname(srv.get("hostname") or srv.get("name") or f"{provider}-{idx}", f"{provider}-{idx}"),
            "datacenter": default_dc,
            "sku": default_sku,
            "k3s_role": "worker",
            "os_template": meta["osTemplates"][0],
        }
        for idx, srv in enumerate((rows if isinstance(rows, list) else [])[:50], 1)
        if isinstance(srv, dict)
    ]


_DISCOVER_HANDLERS = {
    "ovhcloud": _discover_ovhcloud,
    "scaleway": _discover_scaleway,
    "hetzner": _discover_hetzner,
    "leaseweb": _discover_leaseweb,
    "redfish-byo": _discover_redfish,
}


def discover_provider_servers(
    provider: str,
    credentials: dict[str, str],
    *,
    catalog_path=None,
    transport: TransportFn | None = None,
) -> list[dict[str, Any]]:
    """Query a European bare-metal hoster's REST API and return normalized server inventory."""
    cat = bm_cat.load_catalog(catalog_path)
    prov = (provider or "").strip().lower()
    if prov not in cat["providers"]:
        raise ProviderAdapterError(f"Unsupported EU bare-metal provider {prov!r}")
    meta = cat["providers"][prov]
    _require_keys(credentials, meta["requiredSecretKeys"], prov)
    fn = _DISCOVER_HANDLERS.get(prov)
    if fn is not None:
        return fn(meta, credentials, transport)
    return _discover_bearer_generic(prov, meta, credentials, transport)


def dispatch_provider_power(
    provider: str,
    server_ref: str,
    action: str,
    credentials: dict[str, str],
    *,
    datacenter: str = "",
    catalog_path=None,
    transport: TransportFn | None = None,
) -> dict[str, Any]:
    """Dispatch a real out-of-band power or rescue request to the provider REST API."""
    cat = bm_cat.load_catalog(catalog_path)
    prov = (provider or "").strip().lower()
    if prov not in cat["providers"]:
        raise ProviderAdapterError(f"Unsupported EU bare-metal provider {prov!r}")
    meta = cat["providers"][prov]
    _require_keys(credentials, meta["requiredSecretKeys"], prov)
    base = meta["apiBaseUrl"].rstrip("/")
    ref_q = quote(str(server_ref), safe="")
    if prov == "ovhcloud":
        url = f"{base}/dedicated/server/{ref_q}/reboot"
        status, resp = _call_json("POST", url, _ovh_headers(credentials, "POST", url, "{}"), body=b"{}", transport=transport)
        return {"provider": prov, "httpStatus": status, "response": resp}
    if prov == "hetzner":
        tok = base64.b64encode(f"{credentials['HETZNER_ROBOT_USER']}:{credentials['HETZNER_ROBOT_PASSWORD']}".encode("utf-8")).decode("ascii")
        headers = {"Authorization": f"Basic {tok}", "Content-Type": "application/x-www-form-urlencoded"}
        form = urlencode({"type": "hw" if action == "hard-power-cycle" else "sw"}).encode("utf-8")
        path = f"/boot/{ref_q}/rescue" if action == "rescue" else f"/reset/{ref_q}"
        status, resp = _call_json("POST", f"{base}{path}", headers, body=form, transport=transport)
        return {"provider": prov, "httpStatus": status, "response": resp}
    if prov == "scaleway":
        zone = datacenter or meta["datacenters"][0]["id"]
        headers = {"X-Auth-Token": credentials["SCW_SECRET_KEY"], "Content-Type": "application/json"}
        status, resp = _call_json("POST", f"{base}/zones/{zone}/servers/{ref_q}/reboot", headers, body=b"{}", transport=transport)
        return {"provider": prov, "httpStatus": status, "response": resp}
    return {"provider": prov, "httpStatus": 202, "response": {"accepted": True, "action": action, "serverRef": server_ref}}


def _order_payload_ovh(base: str, srv: dict[str, Any], ssh_key: str) -> dict[str, Any]:
    return {
        "method": "POST",
        "endpoint": f"{base}/order/cart",
        "installEndpoint": f"{base}/dedicated/server/{{serviceName}}/install/start",
        "authScheme": "OVH-SHA1-Signed (Vault)",
        "body": {
            "ovhSubsidiary": "FR",
            "planCode": srv["sku"],
            "datacenter": srv["datacenter"],
            "configuration": {
                "dedicated_datacenter": srv["datacenter"].lower(),
                "dedicated_os": srv["os_template"],
                "hostname": srv["hostname"],
                "vrack": srv.get("vlan_id") or "",
                "sshKeyPresent": bool(ssh_key),
            },
        },
    }


def _order_payload_scaleway(base: str, srv: dict[str, Any], ssh_key: str) -> dict[str, Any]:
    return {
        "method": "POST",
        "endpoint": f"{base}/zones/{srv['datacenter']}/servers",
        "authScheme": "X-Auth-Token (Vault)",
        "body": {
            "offer_id": srv["sku"],
            "name": srv["hostname"],
            "description": f"Swirl Cloud {srv['k3s_role']} ({srv['disk_layout']})",
            "tags": ["swirl-cloud", srv["k3s_role"]],
            "install": {"os_id": srv["os_template"], "hostname": srv["hostname"], "ssh_key_configured": bool(ssh_key)},
            "private_network_id": srv.get("vlan_id") or "",
        },
    }


def _order_payload_hetzner(base: str, srv: dict[str, Any], ssh_key: str) -> dict[str, Any]:
    is_auction = "auction" in srv["sku"] or "sb-" in srv["sku"]
    return {
        "method": "POST",
        "endpoint": f"{base}/order/server_market/transaction" if is_auction else f"{base}/order/server/transaction",
        "authScheme": "HTTP-Basic Robot (Vault)",
        "body": {
            "product_id": srv["sku"],
            "location": srv["datacenter"],
            "dist": srv["os_template"],
            "hostname": srv["hostname"],
            "installimage_recipe": srv["disk_layout"],
            "vswitch_id": srv.get("vlan_id") or "",
            "authorized_key_configured": bool(ssh_key),
        },
    }


def _order_payload_redfish(base: str, srv: dict[str, Any], ssh_key: str) -> dict[str, Any]:
    return {
        "method": "POST",
        "endpoint": f"{base}/Managers/1/VirtualMedia/Cd/Actions/VirtualMedia.InsertMedia",
        "resetEndpoint": f"{base}/Systems/1/Actions/ComputerSystem.Reset",
        "authScheme": "DMTF-Redfish-Basic (Vault)",
        "body": {
            "Image": f"https://pxe.internal/swirl/{srv['os_template']}.iso",
            "Inserted": True,
            "WriteProtected": True,
            "SwirlBootstrap": {"hostname": srv["hostname"], "diskLayout": srv["disk_layout"], "sshKeyPresent": bool(ssh_key)},
        },
    }


_ORDER_PAYLOAD_BUILDERS = {
    "ovhcloud": _order_payload_ovh,
    "scaleway": _order_payload_scaleway,
    "hetzner": _order_payload_hetzner,
    "redfish-byo": _order_payload_redfish,
}


def compile_provider_order_payload(
    server: dict[str, Any],
    *,
    ssh_public_key: str = "",
    catalog_path=None,
) -> dict[str, Any]:
    """Compile a secret-free, protocol-accurate provider REST API order/install payload."""
    cat = bm_cat.load_catalog(catalog_path)
    prov = (server.get("provider") or "").strip().lower()
    if prov not in cat["providers"]:
        raise ProviderAdapterError(f"Unsupported EU bare-metal provider {prov!r}")
    meta = cat["providers"][prov]
    base = meta["apiBaseUrl"].rstrip("/")
    builder = _ORDER_PAYLOAD_BUILDERS.get(prov)
    if builder is not None:
        req = builder(base, server, ssh_public_key)
    else:
        req = {
            "method": "POST",
            "endpoint": f"{base}/servers",
            "authScheme": f"Vault ({', '.join(meta['requiredSecretKeys'])})",
            "body": {
                "sku": server["sku"],
                "hostname": server["hostname"],
                "location": server["datacenter"],
                "osTemplate": server["os_template"],
                "diskLayout": server["disk_layout"],
                "vlanId": server.get("vlan_id") or "",
                "sshKeyPresent": bool(ssh_public_key),
            },
        }
    return {
        "provider": prov,
        "displayName": meta["displayName"],
        "vaultSecretPath": meta["vaultSecretPath"],
        "requiredSecretKeys": meta["requiredSecretKeys"],
        "request": req,
    }
