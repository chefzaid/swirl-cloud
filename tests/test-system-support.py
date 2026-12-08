#!/usr/bin/env python3
"""Guards for the tested systems (config/platform.env SUPPORTED_SYSTEMS and
SUPPORTED_ARCHITECTURES): the installer refuses another system or architecture
before changing the host unless --allow-untested-system, says which ones are
tested, leaves --validate-only alone; the setup hub reads the same list, blocks on
an untested system and passes the flag when the operator installs anyway; Ansible
can pass it too."""
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import tui_checks  # noqa: E402


def problem(release, architecture):
    with tempfile.NamedTemporaryFile("w", suffix=".os-release") as handle:
        handle.write(release)
        handle.flush()
        script = (f'source "{ROOT}/config/platform.env"; source "{ROOT}/scripts/lib/system-support.sh"; '
                  f'system_support_problem "{handle.name}" "{architecture}"')
        result = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
    return result.returncode, result.stdout


class Shell(unittest.TestCase):
    def test_only_the_tested_systems_pass(self):
        self.assertEqual((0, ""), problem('ID=ubuntu\nVERSION_ID="26.04"\n', "x86_64"))
        for release, architecture, said in (('ID=ubuntu\nVERSION_ID="24.04"\n', "x86_64", "ubuntu-24.04"),
                                            ('ID=debian\nVERSION_ID="13"\n', "x86_64", "debian-13"),
                                            ("", "x86_64", "unknown-unknown"),
                                            ('ID=ubuntu\nVERSION_ID="26.04"\n', "aarch64", "aarch64")):
            with self.subTest(release=release, architecture=architecture):
                code, output = problem(release, architecture)
                self.assertEqual(1, code)
                self.assertIn(said, output)
                self.assertIn("tested", output)

    def test_the_installer_checks_before_any_host_change_unless_told(self):
        installer = (ROOT / "install-control-plane.sh").read_text()
        check = installer.index('system_problem="$(system_support_problem)"')
        first_sudo = re.search(r"(?m)^[ \t]*[^#\s][^#\n]*\bsudo\s", installer).start()
        self.assertLess(check, first_sudo, "the check runs after a host change")
        self.assertIn('if [[ "$VALIDATE_ONLY" != true ]]; then', installer[check - 400:check])
        self.assertIn("--allow-untested-system) ALLOW_UNTESTED_SYSTEM=true", installer)
        self.assertIn("Pass --allow-untested-system to install anyway", installer)
        self.assertIn("--allow-untested-system", (ROOT / "ansible/install.yml").read_text())

    def test_joining_servers_are_checked_the_same_way(self):
        worker = (ROOT / "scripts/install-k3s-worker.sh").read_text()
        check = worker.index('system_problem="$(system_support_problem "${SWIRL_CLOUD_OS_RELEASE:-/etc/os-release}")"')
        self.assertLess(check, worker.index("# Reject role collisions before transport/account setup or any host changes."))
        self.assertIn("--allow-untested-system) ALLOW_UNTESTED_SYSTEM=true", worker)
        enrollment = (ROOT / "scripts/lib/node-enrollment.sh").read_text()
        self.assertIn('"$SYSTEM_SUPPORT_LIBRARY" "$target:$remote_dir/scripts/lib/"', enrollment)
        self.assertIn('SUPPORTED_SYSTEMS=$(printf \'%q\' "${SUPPORTED_SYSTEMS:-}")', enrollment)
        self.assertIn("worker_args+=(--allow-untested-system)", enrollment)
        self.assertIn("--allow-untested-system) ALLOW_UNTESTED_SYSTEM=true", (ROOT / "scripts/add-k3s-workers.sh").read_text())
        installer = (ROOT / "install-control-plane.sh").read_text()
        for manager in ("control_plane_manager_args", "worker_manager_args"):
            self.assertIn(f"[[ \"$ALLOW_UNTESTED_SYSTEM\" != true ]] || {manager}+=(--allow-untested-system)", installer)


class SetupHub(unittest.TestCase):
    def checks(self, release, machine):
        with mock.patch.object(tui_checks, "os_release", return_value=release), \
                mock.patch.object(tui_checks.platform, "machine", return_value=machine):
            return {name: (state, detail) for state, name, detail in tui_checks.system_checks(ROOT)[:2]}

    def test_it_reads_the_same_list(self):
        ok = self.checks({"ID": "ubuntu", "VERSION_ID": '"26.04"', "PRETTY_NAME": '"Ubuntu 26.04 LTS"'}, "x86_64")
        self.assertEqual((tui_checks.PASS, tui_checks.PASS), (ok["Operating system"][0], ok["Architecture"][0]))
        old = self.checks({"ID": "ubuntu", "VERSION_ID": '"24.04"', "PRETTY_NAME": '"Ubuntu 24.04 LTS"'}, "aarch64")
        self.assertEqual(tui_checks.FAIL, old["Operating system"][0])
        self.assertIn("tested on ubuntu-26.04 only", old["Operating system"][1])
        self.assertEqual(tui_checks.FAIL, old["Architecture"][0])

    def test_installing_anyway_passes_the_flag(self):
        source = (ROOT / "scripts/install-tui.py").read_text()
        self.assertIn('["--allow-untested-system"] if any(c[1] in ("Operating system", "Architecture") for c in failures)', source)
        self.assertIn('[str(ENGINE), "--env-file", str(output), *untested]', source)


if __name__ == "__main__":
    unittest.main()
