#!/usr/bin/env python3
"""Post-quantum transport (ADR 0038). Traefik accepts TLS 1.3 with hybrid
post-quantum key exchange only, in both ingress profiles, and names only groups
Traefik knows (an unknown name drops the TLS options). Cloudflare's edge refuses
TLS 1.2 unless told otherwise, and origin key exchange is left to its automatic
key exchange. Origin
CA certificates are requested as ECDSA P-256, since the Origin CA issues no
post-quantum certificate yet, and the trusted Origin CA bundle holds the ECC root
that signs them beside the RSA one."""
from pathlib import Path
import re
import subprocess
import sys
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "scripts/lib"))
from manifest_checks import helm_layer  # noqa: E402

# Traefik 3.7 pkg/tls CurveIDs entries for the hybrid groups.
HYBRID_GROUPS = {"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"}


class Traefik(unittest.TestCase):
    def test_both_profiles_accept_only_tls13_hybrid_key_exchange(self):
        base = yaml.safe_load((ROOT / "config/traefik-values.yaml").read_text())
        ha = helm_layer(base, yaml.safe_load((ROOT / "config/traefik-ha-values.yaml").read_text()))
        for profile, values in (("single node", base), ("HA", ha)):
            with self.subTest(profile=profile):
                options = values["tlsOptions"]["default"]
                self.assertEqual(options["minVersion"], "VersionTLS13")
                self.assertTrue(options["curvePreferences"])
                self.assertLessEqual(set(options["curvePreferences"]), HYBRID_GROUPS)
                self.assertNotIn("cipherSuites", options)


class Cloudflare(unittest.TestCase):
    def test_the_edge_refuses_tls_12_by_default(self):
        self.assertIn('MIN_TLS_VERSION="${CLOUDFLARE_MIN_TLS_VERSION:-1.3}"',
                      (ROOT / "scripts/configure-cloudflare.sh").read_text())

    def test_the_deprecated_origin_key_share_setting_is_left_alone(self):
        # It would make Cloudflare lead with the obsolete Kyber draft, which
        # Traefik refuses; automatic key exchange learns X25519MLKEM768 instead.
        self.assertNotIn("set_zone_value cache/origin_post_quantum_encryption",
                         (ROOT / "scripts/configure-cloudflare.sh").read_text())

    def test_origin_certificates_are_ecdsa(self):
        for path in ("scripts/configure-cloudflare.sh", "scripts/configure-application-dns.py"):
            with self.subTest(path=path):
                source = (ROOT / path).read_text()
                self.assertIn("origin-ecc", source)
                self.assertNotIn("origin-rsa", source)
                self.assertNotIn("rsa_keygen_bits", source)
                self.assertIn("ec_paramgen_curve:P-256", source)

    def test_the_origin_ca_bundle_trusts_the_ecc_root(self):
        listing = subprocess.run(
            "openssl crl2pkcs7 -nocrl -certfile config/cloudflare-origin-ca.pem | openssl pkcs7 -print_certs -noout",
            shell=True, cwd=ROOT, check=True, capture_output=True, text=True).stdout
        # OpenSSL 3.0 prints "OU = ...", later versions "OU=...".
        units = re.findall(r"OU\s*=\s*([^,\n]+)", listing)
        for unit in ("CloudFlare Origin SSL Certificate Authority", "CloudFlare Origin SSL ECC Certificate Authority"):
            self.assertIn(unit, [found.strip() for found in units])


if __name__ == "__main__":
    unittest.main()
