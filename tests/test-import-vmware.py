#!/usr/bin/env python3
"""Tests for VMware vSphere / OVF exit & KubeVirt migration planner (TODO §66)."""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts/import-vmware.py"


class ImportVmwareTests(unittest.TestCase):
    def test_mixed_10_vm_csv_with_windows_drivers_and_blockers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = pathlib.Path(tmp)
            inv = t / "vsphere-export.csv"
            inv.write_text(
                "name,guest_os,vcpus,memory_mib,disks_gib,firmware,network,has_snapshots,has_rdm\n"
                "erp-app-01,Ubuntu 24.04 LTS,4,16384,80;200,efi,prod-vlan,false,false\n"
                "erp-db-01,Debian 12,8,32768,100;500,bios,prod-vlan,true,false\n"
                "ad-dc-01,Windows Server 2022,2,8192,80,efi,corp-vlan,false,false\n"
                "sql-win-01,Windows Server 2019,4,16384,100;300,efi,corp-vlan,true,true\n"
                "web-01,Rocky Linux 9,2,4096,40,bios,dmz-vlan,false,false\n"
                "web-02,Rocky Linux 9,2,4096,40,bios,dmz-vlan,false,false\n"
                "rds-01,Windows Server 2022,4,16384,120,efi,corp-vlan,false,false\n"
                "files-01,Windows Server 2022,2,8192,80;400,efi,corp-vlan,false,false\n"
                "ci-01,Ubuntu 24.04 LTS,4,8192,80,bios,dev-vlan,false,false\n"
                "mon-01,Ubuntu 24.04 LTS,2,8192,80,bios,mgmt-vlan,false,false\n",
                encoding="utf-8",
            )
            out = t / "plan"
            res = subprocess.run(
                [sys.executable, str(SCRIPT), str(inv), "--output", str(out), "--json"],
                text=True, capture_output=True, check=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            report = json.loads(res.stdout)
            self.assertEqual(report["vm_count"], 10)
            self.assertEqual(report["linux_vm_count"], 6)
            self.assertEqual(report["windows_vm_count"], 4)
            # Fixed migration fee: 6 * 150 + 4 * 250 = 1900.0 EUR
            self.assertEqual(report["fixed_migration_fee_eur"], 1900.0)
            self.assertGreater(report["monthly_hosting_eur"], 0.0)
            # RDM blocker flagged, 2 snapshot warnings flagged
            self.assertEqual(len(report["blockers"]), 1)
            self.assertIn("sql-win-01", report["blockers"][0])
            self.assertEqual(len(report["warnings"]), 2)

            # Inspect Windows KubeVirt manifest for UEFI, TPM 2.0, Hyper-V, and VirtIO ISO
            win_docs = list(yaml.safe_load_all((out / "manifests/ad-dc-01.yaml").read_text(encoding="utf-8")))
            vm_doc = next(d for d in win_docs if d["kind"] == "VirtualMachine")
            dom = vm_doc["spec"]["template"]["spec"]["domain"]
            self.assertIn("hyperv", dom["features"])
            self.assertIn("tpm", dom["devices"])
            self.assertTrue(dom["firmware"]["bootloader"]["efi"]["secureBoot"])
            self.assertTrue(
                any(v.get("name") == "virtio-drivers" for v in vm_doc["spec"]["template"]["spec"]["volumes"])
            )

            # Verify report markdown & multi-disk DataVolumes generated
            self.assertTrue((out / "migration-report.md").is_file())
            sql_docs = list(yaml.safe_load_all((out / "manifests/sql-win-01.yaml").read_text(encoding="utf-8")))
            dvs = [d for d in sql_docs if d["kind"] == "DataVolume"]
            self.assertEqual(len(dvs), 2)

    def test_ovf_xml_import(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = pathlib.Path(tmp)
            ovf = t / "legacy-win.ovf"
            ovf.write_text(
                '<?xml version="1.0" encoding="UTF-8"?>\n'
                '<Envelope xmlns="http://schemas.dmtf.org/ovf/envelope/1" '
                'xmlns:ovf="http://schemas.dmtf.org/ovf/envelope/1" '
                'xmlns:rasd="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_ResourceAllocationSettingData">\n'
                '  <DiskSection><Disk ovf:diskId="vmdisk1" ovf:capacity="120"/></DiskSection>\n'
                '  <VirtualSystem ovf:id="accounting-win">\n'
                '    <OperatingSystemSection ovf:id="103"><Description>Microsoft Windows Server 2022</Description></OperatingSystemSection>\n'
                '    <VirtualHardwareSection>\n'
                '      <Item><rasd:ResourceType>3</rasd:ResourceType><rasd:VirtualQuantity>4</rasd:VirtualQuantity></Item>\n'
                '      <Item><rasd:ResourceType>4</rasd:ResourceType><rasd:VirtualQuantity>16384</rasd:VirtualQuantity></Item>\n'
                '    </VirtualHardwareSection>\n'
                '  </VirtualSystem>\n'
                '</Envelope>\n',
                encoding="utf-8",
            )
            out = t / "ovf-plan"
            res = subprocess.run(
                [sys.executable, str(SCRIPT), str(ovf), "--output", str(out), "--json"],
                text=True, capture_output=True, check=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            report = json.loads(res.stdout)
            self.assertEqual(report["vm_count"], 1)
            self.assertEqual(report["windows_vm_count"], 1)
            self.assertEqual(report["vms"][0]["target_size"], "vm-standard-4")

    def test_rejects_ovf_doctype_xxe_and_caps_long_vm_slugs(self) -> None:
        import importlib.util

        spec = importlib.util.spec_from_file_location("import_vmware_mod", SCRIPT)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        with tempfile.TemporaryDirectory() as tmp:
            t = pathlib.Path(tmp)
            ovf = t / "evil.ovf"
            ovf.write_text(
                '<?xml version="1.0"?>\n'
                '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>\n'
                '<Envelope><VirtualSystem id="&xxe;"/></Envelope>\n',
                encoding="utf-8",
            )
            with self.assertRaises(mod.VmwareImportError):
                mod.load_vsphere_inventory(ovf)

        # Long VM name must truncate safely so {slug}-root fits DNS-1123 (<= 63 chars)
        long_slug = mod._slug("very-long-enterprise-vmware-application-server-" + "x" * 60)
        self.assertLessEqual(len(long_slug), 50)
        self.assertLessEqual(len(f"{long_slug}-data-10"), 63)

        # Boolean / non-positive resource quantities and bad namespaces rejected
        with self.assertRaises(mod.VmwareImportError):
            mod._normalize_vm({"name": "bad-bool", "vcpus": True})
        with self.assertRaises(mod.VmwareImportError):
            mod._normalize_vm({"name": "bad-disk", "disks_gib": [0]})
        with self.assertRaises(mod.VmwareImportError):
            mod.render_kubevirt_migration_manifests(
                mod._normalize_vm({"name": "ok-vm"}),
                {"name": "vm-standard-2", "vcpu": 2, "memoryMiB": 4096, "rootDiskGiB": 40},
                [],
                namespace="INVALID_NS!",
            )
        for bad_vc in ("http://vc.example.internal", "https://", "https://user:pass@vc.example.internal"):
            with self.assertRaises(mod.VmwareImportError, msg=f"Should reject vcenter_url {bad_vc!r}"):
                mod.render_kubevirt_migration_manifests(
                    mod._normalize_vm({"name": "ok-vm"}),
                    {"name": "vm-standard-2", "vcpu": 2, "memoryMiB": 4096, "rootDiskGiB": 40},
                    [],
                    namespace="tenant-mig",
                    vcenter_url=bad_vc,
                )

    def test_cli_vcenter_flags_clean_error_and_symlink_refusal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = pathlib.Path(tmp)
            inv = t / "single.json"
            inv.write_text(json.dumps([{"name": "app-01", "guest_os": "Ubuntu 24.04", "vcpus": 2, "memory_mib": 4096}]), encoding="utf-8")
            out = t / "out"
            ok = subprocess.run(
                [
                    sys.executable, str(SCRIPT), str(inv),
                    "--output", str(out),
                    "--vcenter-url", "https://vcenter.internal/sdk",
                    "--vcenter-secret-ref", "vcenter-creds",
                    "--storage-class", "linstor-nvme",
                    "--json",
                ],
                text=True, capture_output=True, check=False,
            )
            self.assertEqual(ok.returncode, 0, ok.stderr)
            docs = list(yaml.safe_load_all((out / "manifests/app-01.yaml").read_text(encoding="utf-8")))
            dv = next(d for d in docs if d["kind"] == "DataVolume")
            self.assertEqual(dv["spec"]["source"]["vddk"]["url"], "https://vcenter.internal/sdk")
            self.assertEqual(dv["spec"]["source"]["vddk"]["secretRef"], "vcenter-creds")
            self.assertEqual(dv["spec"]["storage"]["storageClassName"], "linstor-nvme")

            # Bad vCenter URL exits cleanly with ERROR: (no Python traceback)
            bad = subprocess.run(
                [sys.executable, str(SCRIPT), str(inv), "--output", str(t / "bad"), "--vcenter-url", "http://insecure.internal"],
                text=True, capture_output=True, check=False,
            )
            self.assertEqual(bad.returncode, 1)
            self.assertIn("ERROR:", bad.stderr)
            self.assertNotIn("Traceback", bad.stderr)

            # Symlinked output report is refused
            sym_out = t / "sym-out"
            sym_out.mkdir()
            outside = t / "outside.json"
            outside.write_text("keep", encoding="utf-8")
            (sym_out / "migration-plan.json").symlink_to(outside)
            sym = subprocess.run(
                [sys.executable, str(SCRIPT), str(inv), "--output", str(sym_out)],
                text=True, capture_output=True, check=False,
            )
            self.assertEqual(sym.returncode, 1)
            self.assertIn("symlink", sym.stderr.lower())
            self.assertEqual(outside.read_text(encoding="utf-8"), "keep")


if __name__ == "__main__":
    unittest.main()
