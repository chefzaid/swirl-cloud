#!/usr/bin/env python3
"""Tests for VM rebuild-from-image and audited serial/VNC console sessions."""

from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import cloud_console_session as console_mod  # noqa: E402
import cloud_control_plane as cp  # noqa: E402
import cozystack_driver  # noqa: E402


class CloudRebuildConsoleTest(unittest.TestCase):
    def _setup_running_vm(self, tmp):
        db = Path(tmp) / "cp.sqlite"
        plane = cp.CloudControlPlane(db, driver=cozystack_driver.InMemoryCozystackDriver())
        t0 = datetime(2026, 6, 1, 10, 0, 0, tzinfo=timezone.utc)
        plane.enroll_host(
            name="hv-eu-01",
            region="eu-west-1",
            zone="eu-west-1a",
            arch="x86_64",
            total_vcpu=32,
            total_memory_mib=65536,
            total_disk_gib=1000,
            actor="ops",
            role="admin",
            now=t0,
        )
        net, _ = plane.create_resource(
            org_id="acme", project_id="web", kind="network", name="net1",
            size="standard", region="eu-west-1", spec={"cidr": "10.60.0.0/24"},
            actor="alice", role="developer", now=t0,
        )
        vol, _ = plane.create_resource(
            org_id="acme", project_id="web", kind="volume", name="data1",
            size="vol-replicated-20", region="eu-west-1", actor="alice", role="developer", now=t0,
        )
        vm, _ = plane.create_resource(
            org_id="acme", project_id="web", kind="vm", name="app01",
            size="vm-standard-2", region="eu-west-1",
            spec={
                "image": "ubuntu-24.04-lts",
                "networkId": net["id"],
                "volumeIds": [vol["id"]],
                "sshPublicKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleTestKey",
            },
            actor="alice", role="developer", now=t0,
        )
        while True:
            job = plane.claim_next_job("worker-1", now=t0)
            if job is None:
                break
            plane.run_job_step(job, "worker-1", now=t0)
        return plane, vm, vol, net, t0

    def test_rebuild_vm_replaces_image_keeps_volumes_and_reconciles_to_running(self):
        with tempfile.TemporaryDirectory() as tmp:
            plane, vm, vol, net, t0 = self._setup_running_vm(tmp)
            self.addCleanup(plane.close)
            rebuilt, job_info = plane.rebuild_vm(
                vm["id"],
                "debian-13",
                actor="alice",
                role="developer",
                now=t0 + timedelta(minutes=5),
            )
            self.assertEqual(rebuilt["actual_state"], "rebuilding")
            self.assertEqual(rebuilt["spec"]["image"], "debian-13")
            self.assertEqual(rebuilt["spec"]["volumeIds"], [vol["id"]])
            self.assertEqual(rebuilt["spec"]["networkId"], net["id"])
            self.assertEqual(rebuilt["spec"]["rebuildCount"], 1)
            self.assertEqual(job_info["image"]["origin"], "official")

            job = plane.claim_next_job("worker-1", now=t0 + timedelta(minutes=6))
            self.assertEqual(job["operation"], "rebuild")
            plane.run_job_step(job, "worker-1", now=t0 + timedelta(minutes=6))
            final_vm = plane.get_resource(vm["id"], actor="alice", role="viewer")
            self.assertEqual(final_vm["actual_state"], "running")

            # Unknown image is refused cleanly
            with self.assertRaises(cp.NotFoundError):
                plane.rebuild_vm(vm["id"], "nonexistent-os-99", actor="alice", role="developer")

    def test_console_session_single_use_hashed_ticket_rbac_and_audit(self):
        with tempfile.TemporaryDirectory() as tmp:
            plane, vm, _, _, t0 = self._setup_running_vm(tmp)
            self.addCleanup(plane.close)

            # Viewer cannot open interactive console
            with self.assertRaises(cp.AuthorizationError):
                console_mod.open_console_session(
                    plane, vm["id"], protocol="serial", actor="bob.viewer", role="viewer", now=t0
                )

            issued = console_mod.open_console_session(
                plane, vm["id"], protocol="vnc", ttl_seconds=300,
                actor="alice", role="developer", now=t0,
            )
            ticket = issued["ticket"]
            self.assertTrue(ticket.startswith("swirl_con_"))
            self.assertNotIn(ticket, issued["session"]["websocket_path"])

            # DB stores only hash, never plaintext ticket
            row = plane.conn.execute(
                "SELECT ticket_hash FROM console_sessions WHERE id=?",
                (issued["session"]["session_id"],),
            ).fetchone()
            self.assertNotEqual(row["ticket_hash"], ticket)

            # Redeem once succeeds; second redemption fails (single-use)
            connected = console_mod.redeem_console_ticket(
                plane, ticket, now=t0 + timedelta(seconds=30)
            )
            self.assertEqual(connected["status"], "connected")
            with self.assertRaises(cp.AuthorizationError):
                console_mod.redeem_console_ticket(plane, ticket, now=t0 + timedelta(seconds=35))

            closed = console_mod.close_console_session(
                plane, issued["session"]["session_id"],
                actor="alice", role="developer", now=t0 + timedelta(seconds=150),
            )
            self.assertEqual(closed["duration_seconds"], 120)

            events = plane.list_audit_events("acme", "web", actor="alice", role="viewer")
            actions = [e["action"] for e in events]
            self.assertIn("vm.console.open", actions)
            self.assertIn("vm.console.connect", actions)
            self.assertIn("vm.console.close", actions)

            # Expired ticket is refused
            exp_issued = console_mod.open_console_session(
                plane, vm["id"], protocol="serial", ttl_seconds=60,
                actor="alice", role="developer", now=t0,
            )
            with self.assertRaises(cp.AuthorizationError):
                console_mod.redeem_console_ticket(
                    plane, exp_issued["ticket"], now=t0 + timedelta(seconds=61)
                )

    def test_swirl_cli_vm_rebuild_and_console(self):
        import json
        import subprocess

        with tempfile.TemporaryDirectory() as tmp:
            plane, vm, _, _, _ = self._setup_running_vm(tmp)
            plane.close()
            db_path = Path(tmp) / "cp.sqlite"
            cli = ROOT / "scripts/swirl-cli.py"

            con = subprocess.run(
                [sys.executable, str(cli), "--db", str(db_path), "--org", "acme", "--project", "web",
                 "--actor", "alice", "--role", "developer", "vm", "console", vm["id"], "--protocol", "serial"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(con.returncode, 0, msg=con.stderr + con.stdout)
            con_data = json.loads(con.stdout)
            self.assertTrue(con_data["ticket"].startswith("swirl_con_"))

            reb = subprocess.run(
                [sys.executable, str(cli), "--db", str(db_path), "--org", "acme", "--project", "web",
                 "--actor", "alice", "--role", "developer", "vm", "rebuild", vm["id"], "--image", "almalinux-9"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(reb.returncode, 0, msg=reb.stderr + reb.stdout)
            reb_data = json.loads(reb.stdout)
            self.assertEqual(reb_data["resource"]["spec"]["image"], "almalinux-9")

    def test_live_k8s_open_websocket_subresource_rejects_non_tenant_and_traversal(self):
        import live_k8s_ops

        client = live_k8s_ops.LiveK8sClient(api_base="http://127.0.0.1:1", token="tok")
        for bad_path in (
            "/apis/subresources.kubevirt.io/v1/namespaces/infra/virtualmachineinstances/vm1/console",
            "/apis/subresources.kubevirt.io/v1/namespaces/tenant-acme-web/virtualmachineinstances/../secrets/console",
            "/api/v1/namespaces/infra/secrets",
            "/apis/subresources.kubevirt.io/v1/namespaces/tenant-acme-web/virtualmachineinstances/vm1/exec",
        ):
            with self.assertRaises(live_k8s_ops.LiveK8sError) as ctx:
                client.open_websocket_subresource(bad_path)
            self.assertEqual(ctx.exception.status_code, 403, msg=bad_path)

    def test_cloud_api_vm_console_websocket_proxy_end_to_end(self):
        import base64
        from http.server import ThreadingHTTPServer
        import importlib.util
        import os
        import socket
        import threading
        import live_k8s_ops

        spec = importlib.util.spec_from_file_location("cloud_api_ws_test", ROOT / "scripts/cloud-api.py")
        cloud_api = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cloud_api)

        def _make_ws_frame(payload: bytes, *, masked: bool, opcode: int = 0x2) -> bytes:
            b1 = 0x80 | (opcode & 0x0F)
            plen = len(payload)
            if masked:
                mask = b"\x12\x34\x56\x78"
                body = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
                return bytes([b1, 0x80 | plen]) + mask + body
            return bytes([b1, plen]) + payload

        def _read_ws_frame(sock: socket.socket) -> tuple[int, bytes]:
            def _rx(n: int) -> bytes:
                out = bytearray()
                while len(out) < n:
                    chunk = sock.recv(n - len(out))
                    if not chunk:
                        raise EOFError("eof")
                    out.extend(chunk)
                return bytes(out)

            b1, b2 = _rx(2)
            opcode = b1 & 0x0F
            masked = bool(b2 & 0x80)
            plen = b2 & 0x7F
            mask = _rx(4) if masked else b""
            data = _rx(plen) if plen else b""
            if masked:
                data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
            return opcode, data

        # Spin up a real local loopback mock KubeVirt subresource WebSocket server
        upstream_seen = []
        upstream_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        upstream_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        upstream_srv.bind(("127.0.0.1", 0))
        upstream_srv.listen(5)
        upstream_port = upstream_srv.getsockname()[1]
        stop_evt = threading.Event()

        def _serve_upstream():
            upstream_srv.settimeout(0.2)
            while not stop_evt.is_set():
                try:
                    conn, _ = upstream_srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                try:
                    conn.settimeout(3.0)
                    buf = bytearray()
                    while b"\r\n\r\n" not in buf:
                        buf.extend(conn.recv(4096))
                    hdr_txt = bytes(buf[:buf.index(b"\r\n\r\n")]).decode("utf-8")
                    lines = hdr_txt.splitlines()
                    req_path = lines[0].split(" ")[1]
                    hdrs = {}
                    for ln in lines[1:]:
                        if ":" in ln:
                            k, v = ln.split(":", 1)
                            hdrs[k.strip().lower()] = v.strip()
                    upstream_seen.append({"path": req_path, "auth": hdrs.get("authorization", "")})
                    acc = console_mod.websocket_accept_key(hdrs["sec-websocket-key"])
                    conn.sendall(
                        (
                            "HTTP/1.1 101 Switching Protocols\r\n"
                            "Upgrade: websocket\r\n"
                            "Connection: Upgrade\r\n"
                            f"Sec-WebSocket-Accept: {acc}\r\n"
                            "Sec-WebSocket-Protocol: plain.kubevirt.io\r\n"
                            "\r\n"
                        ).encode("ascii")
                    )
                    # Echo one binary frame with prefix then close cleanly
                    _op, data = _read_ws_frame(conn)
                    conn.sendall(_make_ws_frame(b"kubevirt:" + data, masked=False, opcode=0x2))
                    conn.sendall(b"\x88\x00")
                finally:
                    conn.close()

        up_thread = threading.Thread(target=_serve_upstream, daemon=True)
        up_thread.start()
        self.addCleanup(lambda: (stop_evt.set(), upstream_srv.close(), up_thread.join(timeout=2)))

        with tempfile.TemporaryDirectory() as tmp:
            plane, vm, _, _, _ = self._setup_running_vm(tmp)
            self.addCleanup(plane.close)
            k8s_client = live_k8s_ops.LiveK8sClient(
                api_base=f"http://127.0.0.1:{upstream_port}",
                token="sa-kubevirt-test-token",
            )
            handler_cls = cloud_api.make_handler(
                plane,
                {"dev-tok": {"actor": "alice", "role": "developer"}},
                live_k8s=k8s_client,
            )
            httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
            api_port = httpd.server_address[1]
            api_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
            api_thread.start()
            self.addCleanup(lambda: (httpd.shutdown(), httpd.server_close(), api_thread.join(timeout=2)))

            def _raw_http(req_str: str) -> tuple[str, dict[str, str], socket.socket, bytes]:
                s = socket.create_connection(("127.0.0.1", api_port), timeout=5.0)
                s.sendall(req_str.encode("utf-8"))
                buf = bytearray()
                while b"\r\n\r\n" not in buf:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    buf.extend(chunk)
                idx = buf.index(b"\r\n\r\n")
                hdr_txt = bytes(buf[:idx]).decode("utf-8", errors="replace")
                rest = bytes(buf[idx + 4:])
                lines = hdr_txt.splitlines()
                hdrs = {}
                for ln in lines[1:]:
                    if ":" in ln:
                        k, v = ln.split(":", 1)
                        hdrs[k.strip().lower()] = v.strip()
                return lines[0], hdrs, s, rest

            issued = console_mod.open_console_session(
                plane, vm["id"], protocol="serial", ttl_seconds=300, actor="alice", role="developer"
            )
            ticket = issued["ticket"]

            # 1. Refuses ticket in URL query string
            st, _, sock, _ = _raw_http(
                f"GET /v1/vms/{vm['id']}/console/serial?ticket={ticket} HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{api_port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                f"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
            )
            sock.close()
            self.assertIn(" 400 ", st)

            # 2. Refuses cross-VM target WITHOUT consuming the ticket
            st, _, sock, _ = _raw_http(
                f"GET /v1/vms/res_other_vm/console/serial HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{api_port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                f"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                f"X-Swirl-Console-Ticket: {ticket}\r\n\r\n"
            )
            sock.close()
            self.assertIn(" 401 ", st)

            # 3. Full bidirectional RFC 6455 browser-protocol proxy (ticket NOT echoed back!)
            ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
            st, hdrs, sock, rest = _raw_http(
                f"GET /v1/vms/{vm['id']}/console/serial HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{api_port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                f"Sec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\n"
                f"Sec-WebSocket-Protocol: swirl-console.v1, swirl-ticket.{ticket}\r\n\r\n"
            )
            try:
                self.assertIn(" 101 ", st)
                self.assertEqual(hdrs.get("sec-websocket-accept"), console_mod.websocket_accept_key(ws_key))
                self.assertEqual(hdrs.get("sec-websocket-protocol"), "swirl-console.v1")
                self.assertNotIn(ticket, str(hdrs))
                sock.sendall(_make_ws_frame(b"uname -a\n", masked=True, opcode=0x2))
                sock.settimeout(5.0)
                if rest:
                    # Handle any bytes piggybacked after headers
                    buf_r = rest
                else:
                    buf_r = b""
                if buf_r:
                    self.assertIn(b"kubevirt:uname -a\n", buf_r)
                else:
                    op, payload = _read_ws_frame(sock)
                    self.assertEqual(op, 0x2)
                    self.assertEqual(payload, b"kubevirt:uname -a\n")
            finally:
                sock.close()

            # 4. Upstream received exact KubeVirt subresource path + SA bearer token
            self.assertEqual(len(upstream_seen), 1)
            self.assertEqual(
                upstream_seen[0]["path"],
                console_mod.kubevirt_subresource_path("acme", "web", vm["id"], "serial"),
            )
            self.assertEqual(upstream_seen[0]["auth"], "Bearer sa-kubevirt-test-token")

            # 5. Replaying the same single-use ticket fails with 401
            st, _, sock, _ = _raw_http(
                f"GET /v1/vms/{vm['id']}/console/serial HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{api_port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                f"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                f"X-Swirl-Console-Ticket: {ticket}\r\n\r\n"
            )
            sock.close()
            self.assertIn(" 401 ", st)

            # 6. Audit events record open -> connect -> close
            # Wait briefly for handler finally block to commit vm.console.close
            import time
            for _ in range(20):
                actions = [e["action"] for e in plane.list_audit_events("acme", "web", actor="alice", role="viewer")]
                if "vm.console.close" in actions:
                    break
                time.sleep(0.05)
            self.assertIn("vm.console.open", actions)
            self.assertIn("vm.console.connect", actions)
            self.assertIn("vm.console.close", actions)

            # 7. Remote --api-url swirl-cli vm console (ticket + live --connect) & vm rebuild
            import json
            import subprocess
            cli = ROOT / "scripts/swirl-cli.py"
            cli_env = {**os.environ, "SWIRL_CLOUD_API_KEY": "dev-tok"}
            base_url = f"http://127.0.0.1:{api_port}"

            # 7a. Remote ticket JSON
            con_json = subprocess.run(
                [sys.executable, str(cli), "--api-url", base_url, "--org", "acme", "--project", "web",
                 "vm", "console", vm["id"], "--protocol", "serial"],
                env=cli_env, capture_output=True, text=True, check=False,
            )
            self.assertEqual(con_json.returncode, 0, con_json.stderr + con_json.stdout)
            self.assertTrue(json.loads(con_json.stdout)["ticket"].startswith("swirl_con_"))

            # 7b. Remote --connect streams real RFC 6455 frames through cloud-api proxy to mock KubeVirt
            con_live = subprocess.run(
                [sys.executable, str(cli), "--api-url", base_url, "--org", "acme", "--project", "web",
                 "vm", "console", vm["id"], "--protocol", "serial", "--connect"],
                input="hostname\n", env=cli_env, capture_output=True, text=True, check=False, timeout=15,
            )
            self.assertEqual(con_live.returncode, 0, con_live.stderr + con_live.stdout)
            self.assertEqual(con_live.stdout, "kubevirt:hostname\n")
            self.assertEqual(len(upstream_seen), 2)

            # 7c. Remote --connect refuses VNC cleanly
            con_vnc = subprocess.run(
                [sys.executable, str(cli), "--api-url", base_url, "--org", "acme", "--project", "web",
                 "vm", "console", vm["id"], "--protocol", "vnc", "--connect"],
                env=cli_env, capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(con_vnc.returncode, 0)
            self.assertIn("serial", con_vnc.stderr)

            # 7d. Remote vm rebuild works against /v1/projects/{org}/{project}/resources/{id}/rebuild
            reb_rem = subprocess.run(
                [sys.executable, str(cli), "--api-url", base_url, "--org", "acme", "--project", "web",
                 "vm", "rebuild", vm["id"], "--image", "almalinux-9"],
                env=cli_env, capture_output=True, text=True, check=False,
            )
            self.assertEqual(reb_rem.returncode, 0, reb_rem.stderr + reb_rem.stdout)
            self.assertEqual(json.loads(reb_rem.stdout)["resource"]["spec"]["image"], "almalinux-9")

    def test_proxy_websocket_streams_survives_ssl_want_read(self):
        import socket
        import ssl
        import threading

        c_a, c_b = socket.socketpair()
        u_a, u_b = socket.socketpair()
        self.addCleanup(c_a.close)
        self.addCleanup(c_b.close)
        self.addCleanup(u_a.close)
        self.addCleanup(u_b.close)

        class _FlakyTlsSocket:
            def __init__(self, inner):
                self._inner = inner
                self._raised = False

            def fileno(self):
                return self._inner.fileno()

            def setblocking(self, flag):
                self._inner.setblocking(flag)

            def settimeout(self, t):
                self._inner.settimeout(t)

            def sendall(self, data):
                self._inner.sendall(data)

            def recv(self, n):
                if not self._raised:
                    self._raised = True
                    raise ssl.SSLWantReadError("simulated partial TLS record")
                return self._inner.recv(n)

        flaky_up = _FlakyTlsSocket(u_a)
        result_box = {}

        def _run_proxy():
            result_box["stats"] = console_mod.proxy_websocket_streams(
                c_a, flaky_up, max_duration_seconds=5.0, idle_timeout_seconds=5.0
            )

        t = threading.Thread(target=_run_proxy, daemon=True)
        t.start()
        u_b.sendall(b"hello-after-ssl-want-read")
        received = c_b.recv(1024)
        u_b.shutdown(socket.SHUT_WR)
        t.join(timeout=3.0)
        self.assertEqual(received, b"hello-after-ssl-want-read")
        self.assertEqual(result_box["stats"]["reason"], "upstream_closed")
        self.assertEqual(result_box["stats"]["bytes_out"], len(b"hello-after-ssl-want-read"))

    def test_connect_serial_console_rejects_crlf_header_injection(self):
        with self.assertRaises(cp.ControlPlaneError):
            console_mod.connect_serial_console(
                "http://127.0.0.1:8090", "/v1/vms/vm_1/console/serial\r\nX-Injected: 1",
                ticket="swirl_con_valid",
            )
        with self.assertRaises(cp.ControlPlaneError):
            console_mod.connect_serial_console(
                "http://127.0.0.1:8090", "/v1/vms/vm_1/console/serial",
                ticket="swirl_con_ok\r\nX-Evil: 1",
            )
        with self.assertRaises(cp.ControlPlaneError):
            console_mod.connect_serial_console(
                "http://127.0.0.1:8090", "/v1/vms/vm_1/console/serial",
                ticket="swirl_con_ok", bearer_token="tok\r\nX-Evil: 1",
            )
        with self.assertRaises(cp.ControlPlaneError):
            console_mod.connect_serial_console(
                "https://user:pass@cloud.example.eu", "/v1/vms/vm_1/console/serial",
                ticket="swirl_con_ok",
            )
        with self.assertRaises(cp.ControlPlaneError):
            console_mod.connect_serial_console(
                "http://127.0.0.1:8090", "/v1/vms/vm_1/console/serial",
                ticket="swirl_con_ok", connect_timeout=float("nan"),
            )
        # Oversized 64-bit WebSocket frame header (> 1 MiB) must be rejected immediately
        oversized_hdr = bytearray(b"\x82\x7f" + (console_mod.MAX_WS_FRAME_BYTES + 1).to_bytes(8, "big"))
        with self.assertRaises(cp.ControlPlaneError):
            console_mod.decode_ws_frames(oversized_hdr)


if __name__ == "__main__":
    unittest.main()
