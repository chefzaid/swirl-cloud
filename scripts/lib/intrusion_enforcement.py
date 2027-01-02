#!/usr/bin/env python3
"""Which intrusion-prevention bans the host firewall actually holds (TODO §65).

Reads, on standard input and separated by lines holding only "---": CrowdSec's
`cscli decisions list -o json`, `nft -j list table ip crowdsec`, `nft -j list table
ip6 crowdsec6`, the addresses `fail2ban-client get <jail> banip` prints for every
jail, then `ufw status` and `nft list ruleset`. Prints, for node-exporter's
textfile collector, each tool's active bans and how many of them are in the
firewall: a ban the firewall does not hold blocks nothing.
"""
import ipaddress
import json
import re
import sys

ADDRESS = re.compile(r"[0-9A-Fa-f:.]+(?:/\d+)?")


def _parse_nft_element(element):
    value = element.get("elem", {}).get("val", element) if isinstance(element, dict) else element
    if isinstance(value, dict) and "prefix" in value:
        value = f'{value["prefix"]["addr"]}/{value["prefix"]["len"]}'
    elif isinstance(value, dict) and "range" in value:
        return None
    try:
        return ipaddress.ip_network(str(value), strict=False)
    except ValueError:
        return None


def addresses_in_sets(document):
    """Every address and network in the nftables sets of a `nft -j` table listing."""
    found = []
    try:
        items = json.loads(document or "{}").get("nftables", [])
    except ValueError:
        return found
    for item in items:
        for element in (item.get("set") or {}).get("elem", []):
            net = _parse_nft_element(element)
            if net is not None:
                found.append(net)
    return found


def crowdsec_bans(document):
    try:
        alerts = json.loads(document or "null") or []
    except ValueError:
        return set()
    return {decision["value"] for alert in alerts for decision in alert.get("decisions") or []
            if str(decision.get("scope", "")).lower() == "ip" and decision.get("type") == "ban"}


def contained(address, networks):
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return any(ip in network for network in networks if network.version == ip.version)


def measure(text):
    # Sections are separated by lines holding only "---"; an empty section is empty.
    parts = (re.split(r"(?m)^---\n?", text) + [""] * 5)[:5]
    decisions, crowdsec4, crowdsec6, fail2ban, firewall = parts
    networks = addresses_in_sets(crowdsec4) + addresses_in_sets(crowdsec6)
    crowdsec = crowdsec_bans(decisions)
    banned = {str(ipaddress.ip_address(token)) for token in fail2ban.split() if _is_address(token)}
    held = firewall_addresses(firewall)
    return {"crowdsec": (len(crowdsec), sum(contained(ip, networks) for ip in crowdsec)),
            "fail2ban": (len(banned), len(banned & held))}


def firewall_addresses(text):
    """Whole addresses in the firewall listing (a single-host /32 or /128 counts), so
    1.2.3.4 is not found inside 11.2.3.45."""
    found = set()
    for token in ADDRESS.findall(text):
        address = token.split("/")[0]
        if _is_address(address) and (token == address or token.endswith(("/32", "/128"))):
            found.add(str(ipaddress.ip_address(address)))
    return found


def _is_address(token):
    try:
        ipaddress.ip_address(token)
        return True
    except ValueError:
        return False


def render(counts):
    lines = ["# HELP swirl_cloud_intrusion_bans Addresses an intrusion-prevention tool currently bans.",
             "# TYPE swirl_cloud_intrusion_bans gauge"]
    lines += [f'swirl_cloud_intrusion_bans{{tool="{tool}"}} {total}' for tool, (total, _) in counts.items()]
    lines += ["# HELP swirl_cloud_intrusion_bans_enforced Banned addresses the host firewall holds.",
              "# TYPE swirl_cloud_intrusion_bans_enforced gauge"]
    lines += [f'swirl_cloud_intrusion_bans_enforced{{tool="{tool}"}} {held}' for tool, (_, held) in counts.items()]
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    sys.stdout.write(render(measure(sys.stdin.read())))
