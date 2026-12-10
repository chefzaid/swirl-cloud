#!/usr/bin/env python3
"""Guards for the ban enforcement metrics (scripts/lib/intrusion_enforcement.py):
a CrowdSec ban counts as enforced when the address, or a network holding it, is in
the crowdsec nftables sets; a Fail2ban ban when the firewall listing holds that
exact address (not one that merely contains its digits); missing or unreadable
listings leave bans counted as not enforced, so the compliance check fails safe."""
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import intrusion_enforcement as enforcement  # noqa: E402

DECISIONS = json.dumps([{"decisions": [{"scope": "Ip", "type": "ban", "value": "203.0.113.7"},
                                       {"scope": "Ip", "type": "ban", "value": "198.51.100.9"},
                                       {"scope": "Range", "type": "ban", "value": "192.0.2.0/24"}]},
                        {"decisions": [{"scope": "Ip", "type": "ban", "value": "2001:db8::5"},
                                       {"scope": "Ip", "type": "captcha", "value": "203.0.113.99"}]}])
SET4 = json.dumps({"nftables": [{"set": {"family": "ip", "name": "crowdsec-blacklists-crowdsec",
                                         "elem": ["203.0.113.7", {"elem": {"val": "203.0.113.200", "timeout": 3600}}]}},
                                {"set": {"family": "ip", "name": "crowdsec-blacklists-CAPI",
                                         "elem": [{"prefix": {"addr": "10.9.0.0", "len": 16}}]}}]})
SET6 = json.dumps({"nftables": [{"set": {"family": "ip6", "name": "crowdsec6-blacklists-crowdsec", "elem": ["2001:db8::5"]}}]})
FIREWALL = "Status: active\nAnywhere  REJECT IN  1.2.3.4\nAnywhere  DENY  11.2.3.45\n"


def listing(decisions=DECISIONS, set4=SET4, set6=SET6, fail2ban="1.2.3.4 1.2.3.45", firewall=FIREWALL):
    return "".join(section + "\n---\n" for section in (decisions, set4, set6, fail2ban))[:-1] + "\n" + firewall


class Enforcement(unittest.TestCase):
    def test_counts(self):
        counts = enforcement.measure(listing())
        # 203.0.113.7 and 2001:db8::5 are in the sets, 198.51.100.9 is not; ranges and captchas are not bans of an address.
        self.assertEqual((3, 2), counts["crowdsec"])
        # 1.2.3.4 is in the firewall; 1.2.3.45 only appears inside 11.2.3.45.
        self.assertEqual((2, 1), counts["fail2ban"])

    def test_a_network_in_a_set_holds_its_addresses(self):
        decisions = json.dumps([{"decisions": [{"scope": "ip", "type": "ban", "value": "10.9.4.4"}]}])
        self.assertEqual((1, 1), enforcement.measure(listing(decisions=decisions))["crowdsec"])

    def test_unreadable_listings_fail_safe(self):
        counts = enforcement.measure(listing(set4="not json", set6="{}", firewall=""))
        self.assertEqual((3, 0), counts["crowdsec"])
        self.assertEqual((2, 0), counts["fail2ban"])
        self.assertEqual({"crowdsec": (0, 0), "fail2ban": (0, 0)}, enforcement.measure(listing(decisions="null", fail2ban="")))

    def test_an_empty_section_stays_empty(self):
        # No Fail2ban on the host: the firewall's addresses are not taken for its bans.
        text = f"{DECISIONS}\n---\n{SET4}\n---\n{SET6}\n---\n---\n{FIREWALL}"
        self.assertEqual((0, 0), enforcement.measure(text)["fail2ban"])
        self.assertEqual((3, 2), enforcement.measure(text)["crowdsec"])

    def test_exposition(self):
        text = enforcement.render({"crowdsec": (3, 2), "fail2ban": (2, 1)})
        self.assertIn('swirl_cloud_intrusion_bans{tool="crowdsec"} 3\n', text)
        self.assertIn('swirl_cloud_intrusion_bans_enforced{tool="fail2ban"} 1\n', text)
        self.assertLess(text.index("swirl_cloud_intrusion_bans{"), text.index("# HELP swirl_cloud_intrusion_bans_enforced"))


if __name__ == "__main__":
    unittest.main()
