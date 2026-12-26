#!/usr/bin/env python3
"""Tests for config/vm-images.yaml and scripts/lib/cloud_images.py (TODO §54)."""

from pathlib import Path
import sys
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import cloud_control_plane as cp  # noqa: E402
import cloud_images as ci  # noqa: E402


class CloudImagesAndInitTests(unittest.TestCase):
    def test_official_catalogue_and_custom_org_shared_image_isolation(self):
        imgs = ci.load_and_validate_images()
        for expected in ("ubuntu-24.04-lts", "debian-13", "almalinux-9", "talos-1.9-immutable"):
            self.assertIn(expected, imgs)

        with tempfile.TemporaryDirectory() as tmp:
            plane = cp.CloudControlPlane(Path(tmp) / "imgs.sqlite3")
            try:
                off = ci.resolve_image(plane, org_id="acme", project_id="p1", image_id="ubuntu-24.04-lts", arch="arm64")
                self.assertEqual(off["origin"], "official")
                self.assertEqual(off["arch"], "arm64")

                # Register custom org-shared image in acme/p1
                shared = ci.register_custom_image(
                    plane, org_id="acme", project_id="p1", name="golden-app-img",
                    image_format="qcow2", arch="x86_64", sha256="f" * 64,
                    source_uri="s3://acme-images/golden.qcow2", share_with_org=True,
                )
                # Sibling project acme/p2 can resolve it on x86_64, refused on arm64
                res_p2 = ci.resolve_image(plane, org_id="acme", project_id="p2", image_id=shared["id"], arch="x86_64")
                self.assertEqual(res_p2["origin"], "custom")
                with self.assertRaises(ci.VmImageError):
                    ci.resolve_image(plane, org_id="acme", project_id="p2", image_id=shared["id"], arch="arm64")

                # Another organization is strictly refused!
                with self.assertRaises(cp.AuthorizationError):
                    ci.resolve_image(plane, org_id="other-org", project_id="p1", image_id=shared["id"], arch="x86_64")

                # Private custom image is refused even to sibling project in same org!
                priv = ci.register_custom_image(
                    plane, org_id="acme", project_id="p1", name="private-img",
                    image_format="raw", arch="x86_64", sha256="e" * 64,
                    source_uri="s3://acme-images/priv.raw", share_with_org=False,
                )
                with self.assertRaises(cp.AuthorizationError):
                    ci.resolve_image(plane, org_id="acme", project_id="p2", image_id=priv["id"], arch="x86_64")
            finally:
                plane.close()

    def test_cloud_init_enforces_key_only_ssh_and_blocks_password_downgrade(self):
        out = ci.render_cloud_init(
            hostname="api-01",
            ssh_public_keys=["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyExample alice@acme"],
            default_user="ubuntu",
            ipv4_cidr="10.240.1.10/24",
            gateway="10.240.1.1",
            nameservers=["10.240.1.2"],
        )
        self.assertTrue(out["user_data"].startswith("#cloud-config\n"))
        parsed = yaml.safe_load(out["user_data"])
        self.assertFalse(parsed["ssh_pwauth"])
        self.assertTrue(parsed["disable_root"])
        self.assertTrue(parsed["users"][0]["lock_passwd"])
        self.assertEqual(out["network_config"]["ethernets"]["eth0"]["addresses"], ["10.240.1.10/24"])

        # Reject missing SSH key and password-auth downgrade commands
        with self.assertRaises(ci.VmImageError):
            ci.render_cloud_init(hostname="api-01", ssh_public_keys=[])
        with self.assertRaises(ci.VmImageError):
            ci.render_cloud_init(
                hostname="api-01",
                ssh_public_keys=["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyExample alice@acme"],
                user_data_commands=["echo 'PasswordAuthentication yes' >> /etc/ssh/sshd_config"],
            )

    def test_golden_image_cdi_manifests_match_driver_datasources_and_filter_eol(self):
        import cozystack_driver as cd
        out = ci.render_golden_image_manifests(arch="x86_64", as_of="2026-12-17")
        self.assertEqual(out["namespace"], cd.GOLDEN_IMAGE_NAMESPACE)
        self.assertEqual(out["skippedEol"], [])
        self.assertEqual(len(out["images"]), 8)
        docs = out["manifests"]
        self.assertEqual(docs[0]["kind"], "Namespace")
        self.assertEqual(docs[0]["metadata"]["name"], cd.GOLDEN_IMAGE_NAMESPACE)
        dvs = [d for d in docs if d["kind"] == "DataVolume"]
        dss = [d for d in docs if d["kind"] == "DataSource"]
        self.assertEqual(len(dvs), 8)
        self.assertEqual(len(dss), 8)
        for dv in dvs:
            self.assertIn("@sha256:", dv["spec"]["source"]["registry"]["url"])
            self.assertEqual(dv["metadata"]["namespace"], cd.GOLDEN_IMAGE_NAMESPACE)
        ds_names = {d["metadata"]["name"] for d in dss}
        for img_id in ("ubuntu-26.04-lts", "ubuntu-24.04-lts", "debian-13", "almalinux-10", "almalinux-9", "rocky-10", "talos-1.15-immutable", "talos-1.9-immutable"):
            self.assertIn(cd._k8s_name(img_id), ds_names)

        # EOL images are automatically excluded; fail-closed if all images are past EOL
        later = ci.render_golden_image_manifests(arch="arm64", as_of="2029-06-01")
        self.assertIn("ubuntu-24.04-lts", later["skippedEol"])
        self.assertIn("talos-1.9-immutable", later["skippedEol"])
        self.assertEqual(len(later["images"]), 6)
        with self.assertRaises(ci.VmImageError):
            ci.render_golden_image_manifests(arch="x86_64", as_of="2036-01-01")
        with self.assertRaises(ci.VmImageError):
            ci.render_golden_image_manifests(arch="ppc64le", as_of="2026-12-17")

    def test_security_guards_block_ssh_key_newline_injection_root_user_ssrf_uri_and_reserved_ns(self):
        # Multiline SSH key injection, root default_user, and multi-space password downgrade blocked
        with self.assertRaises(ci.VmImageError):
            ci.render_cloud_init(
                hostname="api-01",
                ssh_public_keys=["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest alice\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEvil mallory"],
            )
        with self.assertRaises(ci.VmImageError):
            ci.render_cloud_init(
                hostname="api-01",
                ssh_public_keys=["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest alice"],
                default_user="root",
            )
        with self.assertRaises(ci.VmImageError):
            ci.render_cloud_init(
                hostname="api-01",
                ssh_public_keys=["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest alice"],
                user_data_commands=["echo 'PasswordAuthentication   yes' >> /etc/ssh/sshd_config"],
            )
        # Bare string user_data_commands or malformed static IP/gateway must be refused
        with self.assertRaises(ci.VmImageError):
            ci.render_cloud_init(
                hostname="api-01",
                ssh_public_keys=["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest alice"],
                user_data_commands="chpasswd",
            )
        with self.assertRaises(ci.VmImageError):
            ci.render_cloud_init(
                hostname="api-01",
                ssh_public_keys=["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest alice"],
                ipv4_cidr="not-an-ip",
            )

        # Reserved platform namespace & bad registry prefix rejected
        with self.assertRaises(ci.VmImageError):
            ci.render_golden_image_manifests(arch="x86_64", namespace="infra", as_of="2026-12-17")
        with self.assertRaises(ci.VmImageError):
            ci.render_golden_image_manifests(arch="x86_64", registry_prefix="https://evil.example/img", as_of="2026-12-17")

        # SSRF / file:// source_uri and unauthorized token scope rejected
        with tempfile.TemporaryDirectory() as tmp:
            plane = cp.CloudControlPlane(Path(tmp) / "imgs2.sqlite3")
            try:
                for bad_uri in ("file:///etc/passwd", "https://169.254.169.254/latest", "http://bucket.example/a.qcow2"):
                    with self.assertRaises(ci.VmImageError, msg=f"Should reject {bad_uri}"):
                        ci.register_custom_image(
                            plane, org_id="acme", project_id="p1", name="bad",
                            image_format="qcow2", arch="x86_64", sha256="a" * 64,
                            source_uri=bad_uri,
                        )
                with self.assertRaises(cp.AuthorizationError):
                    ci.register_custom_image(
                        plane, org_id="acme", project_id="p1", name="blocked",
                        image_format="qcow2", arch="x86_64", sha256="a" * 64,
                        source_uri="s3://acme-images/ok.qcow2",
                        allowed_actions={"resource.read"},
                    )
            finally:
                plane.close()


if __name__ == "__main__":
    unittest.main()
