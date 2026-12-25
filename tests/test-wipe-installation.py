#!/usr/bin/env python3
"""Guards for ./install.sh --wipe (scripts/wipe-installation.py) on recorded
cluster answers and a fake node client, so nothing is removed: the wipe runs
only on a control plane, after every node answers and the public domain is
typed, never with a backup password that no recovery kit holds; it wipes
workers first and this host last, keeps going when one node fails, and writes
an erasure record of every node. The node script keeps the host baseline."""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import re
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("wipe", ROOT / "scripts/wipe-installation.py")
wipe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wipe)


def node(name, address, control=False, user=None):
    labels = {"kubernetes.io/hostname": name}
    if control:
        labels["node-role.kubernetes.io/control-plane"] = "true"
    annotations = {"node.swirl-cloud.io/ssh-user": user} if user else {}
    return {"metadata": {"name": name, "labels": labels, "annotations": annotations},
            "status": {"addresses": [{"type": "InternalIP", "address": address}]}}


NODES = {"items": [node("cp-1", "10.0.0.1", True), node("w-2", "10.0.0.12"), node("cp-2", "10.0.0.2", True, "ops"),
                   node("w-1", "10.0.0.11")]}
APPLICATION = {"spec": {"source": {"helm": {"parameters": [{"name": "publicDomain", "value": "Swirl.Example"}]}}}}


def cluster(*args):
    if args[:2] == ("get", "nodes"):
        return NODES
    if "application" in args:
        return APPLICATION
    if "persistentvolumeclaims" in args:
        return {"items": [{"metadata": {"namespace": "infra", "name": "vault-0"},
                           "spec": {"resources": {"requests": {"storage": "1Gi"}}}}]}
    if "secrets" in args:
        return {"items": [{}, {}, {}]}
    return {"items": [{"metadata": {"name": "infra"}}]}


class FakeNodes:
    def __init__(self, unreachable=(), failing=()):
        self.unreachable, self.failing, self.checked, self.wiped = set(unreachable), set(failing), [], []

    def check(self, n):
        self.checked.append(n["name"])
        if n["name"] in self.unreachable:
            raise wipe.WipeError("Permission denied (publickey)")

    def wipe(self, n, script):
        assert "PLATFORM_PATHS" in script
        self.wiped.append(n["name"])
        items = [{"item": "/var/lib/longhorn", "kind": "data", "result": "removed", "bytes": 2 ** 30},
                 {"item": "/var/lib/cni", "kind": "data", "result": "absent", "bytes": 0}]
        return items, ("rm: cannot remove '/var/lib/longhorn': Device or resource busy" if n["name"] in self.failing else None)


class Planning(unittest.TestCase):
    def test_workers_first_then_other_control_planes_then_this_host(self):
        planned = wipe.plan_nodes(NODES, "cp-1", {"10.0.0.1"})
        self.assertEqual(["w-1", "w-2", "cp-2", "cp-1"], [n["name"] for n in planned])
        self.assertEqual(["worker", "worker", "control-plane", "control-plane"], [n["role"] for n in planned])
        self.assertTrue(planned[-1]["local"])
        self.assertEqual("ops", planned[2]["ssh_user"])

    def test_this_host_is_found_by_address_too(self):
        self.assertEqual("cp-2", wipe.plan_nodes(NODES, "other-name", {"10.0.0.2", "100.64.0.9"})[-1]["name"])

    def test_it_runs_only_on_a_control_plane_of_this_cluster(self):
        with self.assertRaisesRegex(wipe.WipeError, "on a control plane of this cluster"):
            wipe.plan_nodes(NODES, "laptop", {"192.168.1.5"})
        with self.assertRaisesRegex(wipe.WipeError, "is a worker"):
            wipe.plan_nodes(NODES, "w-1", set())

    def test_domain_from_the_argo_cd_application(self):
        self.assertEqual("swirl.example", wipe.platform_domain(APPLICATION))
        values = {"spec": {"source": {"helm": {"valuesObject": {"publicDomain": "acme.example"}}}}}
        self.assertEqual("acme.example", wipe.platform_domain(values))
        with self.assertRaises(wipe.WipeError):
            wipe.platform_domain({"spec": {"source": {}}})

    def test_confirmation_needs_the_exact_domain(self):
        wipe.confirm("swirl.example", " Swirl.Example ")
        wipe.confirm("swirl.example", None, ask=lambda prompt: "swirl.example", interactive=True)
        for typed in ("swirl", "swirl.example.org", "yes", ""):
            with self.subTest(typed), self.assertRaisesRegex(wipe.WipeError, "nothing was removed"):
                wipe.confirm("swirl.example", typed)
        with self.assertRaisesRegex(wipe.WipeError, "--confirm-domain"):
            wipe.confirm("swirl.example", None, interactive=False)

    def test_backups_without_a_recovery_kit_stop_the_wipe(self):
        with tempfile.TemporaryDirectory() as directory:
            state, env = Path(directory) / "state", Path(directory) / "backup.env"
            state.mkdir()
            self.assertIsNone(wipe.recovery_kit_problem(state, env), "no off-node backups: nothing to lose")
            env.write_text("RESTIC_PASSWORD=x\n")
            self.assertIn("export-recovery-kit.sh", wipe.recovery_kit_problem(state, env))
            (state / "recovery-kit.json").write_text("not json")
            self.assertIsNotNone(wipe.recovery_kit_problem(state, env))
            (state / "recovery-kit.json").write_text(json.dumps({"exported": "2026-11-29T10:00:00Z"}))
            self.assertIsNone(wipe.recovery_kit_problem(state, env))

            # Root-only 0700 parent directories raise PermissionError for non-root callers
            # and must fall back to sudo -n instead of silently returning None.
            with mock.patch.object(Path, "stat", side_effect=PermissionError("denied")), \
                    mock.patch.object(Path, "read_text", side_effect=PermissionError("denied")), \
                    mock.patch.object(wipe.os, "geteuid", return_value=1000), \
                    mock.patch.object(wipe.subprocess, "run") as fake_run:
                fake_run.side_effect = [
                    mock.Mock(returncode=0, stdout="", stderr=""),
                    mock.Mock(returncode=1, stdout="", stderr="No such file"),
                ]
                self.assertIn("export-recovery-kit.sh", wipe.recovery_kit_problem(state, env))
            with mock.patch.object(Path, "stat", side_effect=PermissionError("denied")), \
                    mock.patch.object(wipe.os, "geteuid", return_value=1000), \
                    mock.patch.object(wipe.subprocess, "run",
                                      return_value=mock.Mock(returncode=1, stdout="", stderr="sudo: password required")):
                self.assertIn("cannot inspect", wipe.recovery_kit_problem(state, env))


class Runs(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.records = Path(self.directory.name) / "records"
        patches = [mock.patch.object(wipe, "kubectl_json", side_effect=cluster),
                   mock.patch.object(wipe.socket, "gethostname", return_value="cp-1"),
                   mock.patch.object(wipe, "local_addresses", return_value={"10.0.0.1"}),
                   mock.patch.object(wipe, "recovery_kit_problem", return_value=None),
                   # Never the real client here: on this host it would run the wipe.
                   mock.patch.object(wipe, "Nodes", side_effect=AssertionError("the real node client was used"))]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)

    def tearDown(self):
        self.directory.cleanup()

    def main(self, *args, client):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = wipe.main(["--record-dir", str(self.records), *args], nodes_client=client)
        return code, out.getvalue(), err.getvalue()

    def test_plan_changes_nothing(self):
        client = FakeNodes()
        code, out, _ = self.main("--plan", client=client)
        self.assertEqual(0, code)
        self.assertIn("Plan only: nothing was removed.", out)
        self.assertIn("Off-node backups", out)
        self.assertEqual(([], []), (client.checked, client.wiped))
        self.assertFalse(self.records.exists())

    def test_a_wrong_domain_removes_nothing(self):
        client = FakeNodes()
        code, _, err = self.main("--confirm-domain", "other.example", client=client)
        self.assertEqual((1, []), (code, client.wiped))
        self.assertIn("does not match", err)

    def test_an_unreachable_node_stops_the_wipe_before_anything_is_removed(self):
        client = FakeNodes(unreachable={"cp-2"})
        code, _, err = self.main("--confirm-domain", "swirl.example", client=client)
        self.assertEqual((1, []), (code, client.wiped))
        self.assertIn("cp-2 cannot be wiped over SSH (Permission denied (publickey)); nothing was removed", err)

    def test_a_missing_recovery_kit_stops_the_wipe_unless_acknowledged(self):
        with mock.patch.object(wipe, "recovery_kit_problem", return_value="no recovery kit"):
            client = FakeNodes()
            self.assertEqual(1, self.main("--confirm-domain", "swirl.example", client=client)[0])
            self.assertEqual([], client.wiped)
            code, _, _ = self.main("--confirm-domain", "swirl.example", "--without-recovery-kit", client=client)
        self.assertEqual(0, code)
        record = json.loads(next(self.records.glob("*.json")).read_text())
        self.assertFalse(record["recovery_kit"])

    def test_a_confirmed_wipe_covers_every_node_and_writes_the_record(self):
        client = FakeNodes()
        code, out, _ = self.main("--confirm-domain", "swirl.example", client=client)
        self.assertEqual(0, code)
        self.assertEqual(["w-1", "w-2", "cp-2", "cp-1"], client.wiped)
        record = json.loads(next(self.records.glob("erasure-*.json")).read_text())
        self.assertEqual(("swirl.example", "complete"), (record["domain"], record["result"]))
        self.assertEqual(["infra/vault-0 (1Gi)"], record["inventory"]["volumes"])
        self.assertEqual(3, record["inventory"]["secrets"])
        self.assertRegex(record["started"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertIn("finished", record)
        markdown = next(self.records.glob("erasure-*.md")).read_text()
        self.assertIn("## w-1 (worker)", markdown)
        self.assertIn("1 items removed, 1.00 GiB.", markdown)
        self.assertNotIn("/var/lib/cni", markdown, "absent items stay out of the readable record")
        self.assertIn("## Not removed", markdown)
        self.assertIn("Erasure record:", out)
        self.assertEqual(0o700, self.records.stat().st_mode & 0o777)
        self.assertEqual(0o600, next(self.records.glob("erasure-*.json")).stat().st_mode & 0o777)
        self.assertEqual(0o600, next(self.records.glob("erasure-*.md")).stat().st_mode & 0o777)

    def test_a_failing_node_does_not_stop_the_others_and_is_reported(self):
        client = FakeNodes(failing={"w-2"})
        code, out, err = self.main("--confirm-domain", "swirl.example", client=client)
        self.assertEqual(1, code)
        self.assertEqual(["w-1", "w-2", "cp-2", "cp-1"], client.wiped)
        record = json.loads(next(self.records.glob("*.json")).read_text())
        self.assertEqual("incomplete on w-2", record["result"])
        self.assertIn("Device or resource busy", next(self.records.glob("*.md")).read_text())
        self.assertIn("wipe-node.sh", err)


class NodeScript(unittest.TestCase):
    def test_the_host_baseline_and_off_node_copies_are_not_listed(self):
        script = (ROOT / "scripts/lib/wipe-node.sh").read_text()
        paths = re.search(r"^PLATFORM_PATHS=\((.*?)^\)", script, re.S | re.M).group(1)
        listed = {line.split("#")[0].strip() for line in paths.splitlines()}
        listed = {p for line in listed for p in line.split()}
        for kept in ("/etc/ufw", "/etc/fail2ban", "/etc/crowdsec", "/var/lib/tailscale", "/etc/ssh", "/root",
                     "/root/.ssh", "/var/log/lynis-reports", "/etc/aide", "/etc", "/var", "/var/lib", "/usr/local", "/"):
            self.assertNotIn(kept, listed)
        self.assertTrue(all(p.startswith("/") and p.count("/") >= 2 for p in listed), listed)
        units = re.search(r"^PLATFORM_UNITS=\((.*?)^\)", script, re.S | re.M).group(1).split()
        self.assertNotIn("swirl-cloud-lynis", units)
        self.assertEqual({p.stem for p in (ROOT / "config/host").glob("swirl-cloud-*.service")}, set(units),
                         "every platform unit the repository installs is removed")

    def test_the_remote_command_runs_the_script_from_stdin_with_sudo(self):
        nodes = wipe.Nodes("admin", 2222, "/root/.ssh/id")
        target = {"name": "w-1", "role": "worker", "address": "10.0.0.11", "ssh_user": None, "local": False}
        with mock.patch.object(wipe.subprocess, "run", return_value=mock.Mock(
                returncode=0, stdout='{"item": "/var/lib/longhorn", "kind": "data", "result": "removed", "bytes": 1}\nnoise\n',
                stderr="")) as run:
            items, error = nodes.wipe(target, "SCRIPT")
        command = run.call_args.args[0]
        self.assertEqual(["ssh", "-o", "BatchMode=yes"], command[:3])
        self.assertIn("2222", command)
        self.assertEqual(["-i", "/root/.ssh/id"], command[command.index("-i"):command.index("-i") + 2])
        self.assertEqual("admin@10.0.0.11", command[-2])
        self.assertEqual('if [ "$(id -u)" -eq 0 ]; then bash -s -- --role worker; '
                         'else sudo -n bash -s -- --role worker; fi', command[-1])
        self.assertEqual("SCRIPT", run.call_args.kwargs["input"])
        self.assertEqual((1, None), (len(items), error))
        self.assertEqual("ops@10.0.0.2", nodes.target({"address": "10.0.0.2", "ssh_user": "ops"}))
        self.assertEqual("--", command[-3], "the target can never be read as an option")

    def test_a_node_cannot_turn_its_annotation_or_address_into_an_ssh_option(self):
        """A kubelet sets its own Node's annotations and addresses: an account or
        address that is not one is refused before ssh runs."""
        nodes = wipe.Nodes("admin", 22, None)
        for ssh_user, address in (("-oProxyCommand=touch /tmp/pwned;#", "10.0.0.5"), ("ops admin", "10.0.0.5"),
                                  (None, "-oProxyCommand=id"), (None, "203.0.113.9"), (None, "")):
            with self.subTest(user=ssh_user, address=address), self.assertRaises(wipe.WipeError), \
                    mock.patch.object(wipe, "run") as run:
                nodes.check({"name": "w-1", "address": address, "ssh_user": ssh_user, "local": False})
            run.assert_not_called()
        self.assertEqual("100.64.0.9", nodes.target({"name": "t", "address": "100.64.0.9", "ssh_user": None}).split("@")[-1])



class Entry(unittest.TestCase):
    def test_install_sh_lets_only_the_wipe_run_as_root(self):
        # The wipe needs root on this host; every other ./install.sh command refuses it.
        text = (ROOT / "install.sh").read_text()
        self.assertIn('if [[ $EUID -eq 0 && "${1:-}" != --wipe ]]; then', text)
        self.assertIn("run the wipe as root (sudo ./install.sh --wipe)", (ROOT / "scripts/wipe-installation.py").read_text())


if __name__ == "__main__":
    unittest.main()
