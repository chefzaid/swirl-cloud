#!/usr/bin/env python3
"""configure-ovh-vrack.sh with the real curl against a fake OVHcloud API, and
with stub ip, netplan and /sys/class/net for the node side.

Account: every request is signed as OVHcloud specifies (SHA-1 of secret,
consumer key, method, full URL, body and server time) with the credentials in a
curl configuration, never in arguments; a server's private interface is
attached and its task waited for; an attached or legacy-attached server is
left alone; the private NIC's MAC is discovered; a cancelled task, a vRack the
credentials cannot see and malformed credentials stop the run.

Node: the private address is written to a Netplan file (with a VLAN when asked)
and must come up on that interface; the public default-route interface, the
interface carrying the SSH session, a wrong MAC, an interface that already has
addresses, a public or Tailscale address and an address outside the network
are refused; a failed apply rolls the file back."""
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/configure-ovh-vrack.sh"
AK, AS, CK = "appKey1", "appSecretXYZ", "consumerKeyABC"
NOW = "1700000000"


class FakeOvh(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def reply(self, status, value):
        body = (value if isinstance(value, str) else json.dumps(value)).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def handle_any(self):
        state = self.server.state
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        path = self.path[len("/1.0"):]
        if path == "/auth/time":
            return self.reply(200, NOW)
        url = "https://eu.api.ovh.com/1.0" + path
        expected = "$1$" + hashlib.sha1(f"{AS}{CK}{self.command}{url}{body}{NOW}".encode()).hexdigest()
        if (self.headers.get("X-Ovh-Application"), self.headers.get("X-Ovh-Consumer"), self.headers.get("X-Ovh-Timestamp"),
                self.headers.get("X-Ovh-Signature")) != (AK, CK, NOW, expected):
            state["bad_signatures"] += 1
            return self.reply(403, {"message": "Invalid signature"})
        state["requests"].append((self.command, path, body))
        vrack = "/vrack/pn-123"
        if path == "/vrack":
            return self.reply(200, ["pn-123"])
        if path == f"{vrack}/dedicatedServerInterface" and self.command == "GET":
            return self.reply(200, state["attached"])
        if path == f"{vrack}/dedicatedServerInterface" and self.command == "POST":
            state["attached"].append(json.loads(body)["dedicatedServerInterface"])
            return self.reply(200, {"id": 77, "status": "init"})
        if path == f"{vrack}/dedicatedServerInterfaceDetails":
            return self.reply(200, state["details"])
        if path == f"{vrack}/dedicatedServer":
            return self.reply(200, state["legacy"])
        if path == f"{vrack}/task/77":
            return self.reply(200, {"id": 77, "status": state["task"].pop(0)})
        if path == "/dedicated/server/ns1.example/networking":
            if state["networking"] is None:
                return self.reply(403, {"message": "This call has not been granted"})
            return self.reply(200, state["networking"])
        return self.reply(404, {"message": f"no route {path}"})

    do_GET = do_POST = handle_any


def stub(directory, name, text):
    path = directory / name
    path.write_text("#!/usr/bin/env bash\n" + text)
    path.chmod(0o755)


@unittest.skipUnless(shutil.which("curl") and shutil.which("jq") and shutil.which("sha1sum"), "curl, jq and sha1sum are needed")
class Account(unittest.TestCase):
    def setUp(self):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), FakeOvh)
        self.server.state = {"requests": [], "bad_signatures": 0, "attached": [], "legacy": [], "task": ["todo", "doing", "done"],
                             "details": [{"dedicatedServer": "ns1.example", "dedicatedServerInterface": "iface-1", "name": "eno2"},
                                         {"dedicatedServer": "ns2.example", "dedicatedServerInterface": "iface-2", "name": "eno2"}],
                             "networking": {"interfaces": [{"type": "public", "macs": ["aa:aa:aa:aa:aa:aa"]},
                                                           {"type": "vrack", "macs": ["0C:C4:7A:11:22:33"]}]}}
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        bin_dir = self.directory / "bin"
        bin_dir.mkdir()
        # Send the OVHcloud endpoint to the fake, recording what curl was given.
        stub(bin_dir, "curl", f'printf "%s\\n" "$*" >> "{self.directory}/argv"\nargs=()\n'
             f'for a in "$@"; do args+=("${{a/https:\\/\\/eu.api.ovh.com/http://127.0.0.1:{self.server.server_port}}}"); done\n'
             f'exec {shutil.which("curl")} "${{args[@]}}"\n')
        stub(bin_dir, "sleep", f'echo "sleep $*" >> "{self.directory}/sleeps"\n')
        self.env = {key: value for key, value in os.environ.items() if not key.startswith("OVH_")}
        self.env.update(PATH=f"{bin_dir}:{os.environ['PATH']}", OVH_APPLICATION_KEY=AK, OVH_APPLICATION_SECRET=AS, OVH_CONSUMER_KEY=CK)

    @property
    def state(self):
        return self.server.state

    def run_script(self, *args, **extra):
        before = set(Path("/tmp").glob("swirl-cloud-vrack.*"))
        result = subprocess.run(["bash", str(SCRIPT), *args, "--vrack", "pn-123", "--non-interactive"], env=dict(self.env, **extra),
                                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120)
        self.assertEqual(set(Path("/tmp").glob("swirl-cloud-vrack.*")), before, "the temporary directory is left behind")
        argv = (self.directory / "argv").read_text() if (self.directory / "argv").exists() else ""
        for secret in (AS, CK, AK):
            self.assertNotIn(secret, argv, f"{secret} reached curl's arguments")
        self.assertEqual(self.state["bad_signatures"], 0, "a request was not signed correctly")
        return result

    def calls(self, method):
        return [(path, body) for verb, path, body in self.state["requests"] if verb == method]

    def test_verify_account_reads_only(self):
        result = self.run_script("--verify-account")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("vRack pn-123 access are valid", result.stderr)
        self.assertEqual(self.calls("POST"), [])

    def test_attach_waits_for_the_task_and_discovers_the_mac(self):
        result = self.run_script("--attach-server", "ns1.example")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls("POST"), [("/vrack/pn-123/dedicatedServerInterface", '{"dedicatedServerInterface":"iface-1"}')])
        self.assertEqual(self.state["task"], [])
        self.assertEqual((self.directory / "sleeps").read_text().count("sleep 2"), 2)
        self.assertEqual(result.stdout.strip().splitlines()[-1], "0c:c4:7a:11:22:33")

        # A rerun finds it attached and changes nothing.
        self.state["requests"].clear()
        result = self.run_script("--attach-server", "ns1.example")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("already attached to pn-123", result.stderr)
        self.assertEqual(self.calls("POST"), [])

    def test_a_named_mac_skips_discovery_and_a_denied_discovery_warns(self):
        self.state["details"][0]["name"] = "0C:C4:7A:99:88:77"
        result = self.run_script("--attach-server", "ns1.example")
        self.assertEqual(result.stdout.strip().splitlines()[-1], "0C:C4:7A:99:88:77")
        self.assertNotIn(("/dedicated/server/ns1.example/networking", ""), self.calls("GET"))
        self.state["details"][0]["name"] = "eno2"
        self.state["networking"] = None
        result = self.run_script("--attach-server", "ns1.example")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("MAC discovery was unavailable", result.stderr)
        self.assertEqual(result.stdout.strip().splitlines()[-1], "eno2")

    def test_legacy_and_missing_interfaces(self):
        self.state["details"] = []
        self.state["legacy"] = ["ns1.example"]
        result = self.run_script("--attach-server", "ns1.example")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("legacy server-level association", result.stderr)
        self.state["legacy"] = []
        result = self.run_script("--attach-server", "ns1.example")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("No eligible private interface for ns1.example", result.stderr)
        self.assertEqual(self.calls("POST"), [])

    def test_a_cancelled_task_stops(self):
        self.state["task"] = ["todo", "cancelled"]
        result = self.run_script("--attach-server", "ns1.example")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("cancelled vRack task 77", result.stderr)

    def test_refusals(self):
        cases = [((["--verify-account"], {}), "pn-999", "not available to these OVHcloud credentials"),
                 ((["--verify-account"], {"OVH_CONSUMER_KEY": "bad key\nX-Injected: 1"}), "pn-123", "unexpected characters"),
                 ((["--verify-account"], {"OVH_CONSUMER_KEY": ""}), "pn-123", "Set OVH_APPLICATION_KEY"),
                 ((["--verify-account", "--ovh-endpoint", "ovh-xx"], {}), "pn-123", "must be ovh-eu"),
                 ((["--attach-server", "ns1;reboot"], {}), "pn-123", "Invalid OVHcloud Dedicated Server"),
                 ((["--verify-account"], {}), "vrack-1", "must begin with pn-")]
        for (args, extra), vrack, message in cases:
            with self.subTest(message):
                result = subprocess.run(["bash", str(SCRIPT), *args, "--vrack", vrack, "--non-interactive"],
                                        env=dict(self.env, **extra), stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)
        self.assertEqual(self.calls("POST"), [])
        result = subprocess.run(["bash", str(SCRIPT)], env=self.env, capture_output=True, text=True, timeout=60)
        self.assertIn("Select --attach-server", result.stderr)


class Node(unittest.TestCase):
    """The node side, with ip, netplan, install, cat and find answering from a
    fake host: eno1 is public with the default route, eno2 is the private NIC."""

    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        host = self.directory / "host"
        (host / "sys").mkdir(parents=True)
        (host / "etc").mkdir()
        for name, mac in (("eno1", "aa:aa:aa:aa:aa:aa"), ("eno2", "0c:c4:7a:11:22:33")):
            (host / "sys" / name).mkdir()
            (host / "sys" / name / "address").write_text(mac + "\n")
        (host / "addresses").write_text("eno1 51.0.0.10/24\n")
        bin_dir = self.directory / "bin"
        bin_dir.mkdir()
        stub(bin_dir, "ip", r'''echo "ip $*" >> "$HOST/calls"
case "$*" in
  "-4 route show default") echo "default via 51.0.0.1 dev eno1 proto static" ;;
  "-4 -o address show scope global") awk '{print NR": "$1"    inet "$2" scope global "$1}' "$HOST/addresses" ;;
  "-4 -o address show dev "*" scope global") awk -v d="$6" '$1 == d {print NR": "$1"    inet "$2" scope global "$1}' "$HOST/addresses" ;;
  "-4 -o address show dev "*) awk -v d="$6" '$1 == d {print NR": "$1"    inet "$2" scope global "$1}' "$HOST/addresses" ;;
  "link show dev "*) [[ -d "$HOST/sys/$4" ]] ;;
  "-br link show") ls "$HOST/sys" ;;
  *) echo "unexpected ip $*" >&2; exit 2 ;;
esac
''')
        stub(bin_dir, "cat", 'args=()\nfor a in "$@"; do args+=("${a/#\\/sys\\/class\\/net/$HOST/sys}"); done\nexec /bin/cat "${args[@]}"\n')
        stub(bin_dir, "find", 'if [[ "$1" == /sys/class/net ]]; then shift; set -- "$HOST/sys" "$@"; fi\nexec /usr/bin/find "$@"\n')
        stub(bin_dir, "sudo", 'if [[ "${1:-}" == "-v" ]]; then exit 0; fi\nexec "$@"\n')
        stub(bin_dir, "install", 'echo "install $*" >> "$HOST/calls"\ntarget="$HOST${!#}"\nsource="${@: -2:1}"\nmkdir -p "$(dirname "$target")"\n/bin/cat "$source" > "$target"\n')
        # rm: managed files map into the fake host; everything else is the real rm.
        stub(bin_dir, "rm", 'args=()\nfor a in "$@"; do args+=("${a/#\\/etc/$HOST/etc}"); done\n'
             'PATH="${PATH#*:}" exec rm "${args[@]}"\n')
        # netplan apply: bring up the address the managed file names.
        stub(bin_dir, "netplan", r'''echo "netplan $*" >> "$HOST/calls"
[[ "$1" != apply || -z "${NETPLAN_FAILS:-}" ]] || exit 1
file="$HOST/etc/netplan/90-swirl-cloud-vrack.yaml"
if [[ "$1" == apply && -f "$file" ]]; then
  python3 - "$file" "$HOST/addresses" <<'PY'
import sys, re
text = open(sys.argv[1]).read()
address = re.search(r"- (\S+)", text).group(1)
interface = re.findall(r"^    (\S+):$", text, re.M)[-1]
open(sys.argv[2], "a").write(f"{interface} {address}\n")
PY
fi
''')
        stub(bin_dir, "sleep", "")
        self.host = host
        self.env = dict(os.environ, PATH=f"{bin_dir}:{os.environ['PATH']}", HOST=str(host))
        self.env.pop("SSH_CONNECTION", None)

    def node(self, *args, **extra):
        return subprocess.run(["bash", str(SCRIPT), "--configure-node", "--non-interactive", *args], env=dict(self.env, **extra),
                              stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)

    @property
    def managed(self):
        return self.host / "etc/netplan/90-swirl-cloud-vrack.yaml"

    def test_untagged_then_rerun(self):
        args = ("--private-ip", "10.50.0.12", "--network-cidr", "10.50.0.0/24", "--interface", "eno2",
                "--interface-mac", "0C:C4:7A:11:22:33")
        result = self.node(*args)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "eno2")
        self.assertEqual(self.managed.read_text(), "network:\n  version: 2\n  ethernets:\n    eno2:\n      dhcp4: false\n"
                         "      dhcp6: false\n      addresses:\n        - 10.50.0.12/24\n")
        self.assertRegex((self.host / "calls").read_text(),
                         r"install -o root -g root -m 0600 .*/vrack-netplan\.yaml /etc/netplan/90-swirl-cloud-vrack\.yaml")
        # Already configured: nothing is written again.
        (self.host / "calls").write_text("")
        result = self.node(*args)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("already configured on eno2", result.stderr)
        self.assertNotIn("install", (self.host / "calls").read_text())
        # ...but a different prefix for the same address is refused.
        result = self.node("--private-ip", "10.50.0.12", "--network-cidr", "10.50.0.0/16", "--interface", "eno2")
        self.assertIn("does not match requested vRack prefix 16", result.stderr)

    def test_vlan_found_by_mac(self):
        result = self.node("--private-ip", "172.16.5.9", "--network-cidr", "172.16.0.0/16", "--interface-mac", "0c:c4:7a:11:22:33",
                           "--vlan-id", "42")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "vrack42")
        self.assertIn("Matched OVHcloud private NIC MAC", result.stderr)
        text = self.managed.read_text()
        self.assertIn("  vlans:\n    vrack42:\n      id: 42\n      link: eno2\n", text)
        self.assertIn("- 172.16.5.9/16", text)

    def test_a_failed_apply_is_rolled_back(self):
        result = self.node("--private-ip", "10.50.0.12", "--network-cidr", "10.50.0.0/24", "--interface", "eno2", NETPLAN_FAILS="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("the managed file was rolled back", result.stderr)
        self.assertFalse(self.managed.exists())

    def test_refusals_change_nothing(self):
        cases = [(("--interface", "eno1"), "10.50.0.12", "10.50.0.0/24", {}, "default-route interface eno1"),
                 (("--interface", "eno2"), "10.50.0.12", "10.50.0.0/24", {"SSH_CONNECTION": "10.50.0.2 5000 10.50.0.3 22"},
                  "carries the current SSH bootstrap session"),
                 (("--interface", "eno2"), "10.50.0.12", "10.50.0.0/24", {}, "already has address(es): 10.50.0.3/24"),
                 (("--interface", "eno2", "--interface-mac", "11:22:33:44:55:66"), "10.50.0.12", "10.50.0.0/24", {}, "not expected 11:22:33:44:55:66"),
                 (("--interface", "eno9"), "10.50.0.12", "10.50.0.0/24", {}, "Interface eno9 does not exist"),
                 (("--interface", "eno2;reboot"), "10.50.0.12", "10.50.0.0/24", {}, "Invalid private interface name"),
                 (("--interface", "eno2"), "51.0.0.12", "10.50.0.0/24", {}, "must be an RFC1918"),
                 (("--interface", "eno2"), "100.64.0.12", "100.64.0.0/10", {}, "must be an RFC1918"),
                 (("--interface", "eno2"), "10.60.0.12", "10.50.0.0/24", {}, "is outside 10.50.0.0/24"),
                 (("--interface", "eno2", "--vlan-id", "4095"), "10.50.0.12", "10.50.0.0/24", {}, "VLAN ID must be 1-4094"),
                 (("--interface", "eno2"), "10.50.0.12", "", {}, "are required")]
        for args, address, network, extra, message in cases:
            with self.subTest(message):
                if "SSH" in message or "already has" in message:
                    (self.host / "addresses").write_text("eno1 51.0.0.10/24\neno2 10.50.0.3/24\n")
                result = self.node("--private-ip", address, "--network-cidr", network, *args, **extra)
                (self.host / "addresses").write_text("eno1 51.0.0.10/24\n")
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)
                self.assertFalse(self.managed.exists())


if __name__ == "__main__":
    unittest.main()
