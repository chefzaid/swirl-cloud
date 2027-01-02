#!/usr/bin/env python3
"""Audited browser serial/VNC console session broker for KubeVirt VMs (TODO §54).

Issues short-lived, single-use, SHA-256 hashed console tickets behind Keycloak/RBAC,
never passes tickets in URLs, enforces active-VM and role guardrails, and writes
every open, connect, and close event to `audit_events`.
"""

from __future__ import annotations

import base64
from datetime import timedelta
import hashlib
import math
import os
import secrets
import select
import socket
import ssl
import struct
import sys
import time
from urllib.parse import urlparse

import cloud_control_plane as cp
import cozystack_driver

ALLOWED_PROTOCOLS = frozenset({"serial", "vnc"})
MIN_TTL_SECONDS = 60
MAX_TTL_SECONDS = 900
RFC6455_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
CONSOLE_SUBPROTOCOL = "swirl-console.v1"
TICKET_SUBPROTOCOL_PREFIX = "swirl-ticket."
MAX_WS_FRAME_BYTES = 1024 * 1024


def _positive_finite(value: float, label: str, *, lo: float = 0.1, hi: float = 3600.0) -> float:
    if isinstance(value, bool):
        raise cp.ControlPlaneError(f"{label} must be a finite number, not boolean")
    try:
        out = float(value)
    except (TypeError, ValueError):
        raise cp.ControlPlaneError(f"{label} must be a finite number") from None
    if not math.isfinite(out) or out < lo or out > hi:
        raise cp.ControlPlaneError(f"{label} must be finite and between {lo} and {hi}")
    return out


def websocket_accept_key(ws_key: str) -> str:
    """Compute the RFC 6455 Sec-WebSocket-Accept header value."""
    digest = hashlib.sha1((ws_key.strip() + RFC6455_GUID).encode("ascii")).digest()
    return base64.b64encode(digest).decode("ascii")


def extract_console_ticket(headers) -> tuple[str | None, str | None]:
    """Extract a single-use console ticket from headers without ever using URL query params.

    Supports either:
      1. X-Swirl-Console-Ticket: swirl_con_... (CLI / native WebSocket clients)
      2. Sec-WebSocket-Protocol: swirl-console.v1, swirl-ticket.swirl_con_... (browser WebSocket API)

    Returns (ticket, echo_subprotocol). The ticket token is NEVER returned as echo_subprotocol.
    """
    header_ticket = (headers.get("X-Swirl-Console-Ticket") or "").strip() if headers else ""
    raw_proto = (headers.get("Sec-WebSocket-Protocol") or "").strip() if headers else ""
    offered = [p.strip() for p in raw_proto.split(",") if p.strip()]
    echo_proto = CONSOLE_SUBPROTOCOL if CONSOLE_SUBPROTOCOL in offered else None
    proto_ticket = ""
    for item in offered:
        if item.startswith(TICKET_SUBPROTOCOL_PREFIX):
            proto_ticket = item[len(TICKET_SUBPROTOCOL_PREFIX):].strip()
            break
    ticket = header_ticket or proto_ticket or None
    return ticket, echo_proto


def _send_ws_close_frame(sock: socket.socket, *, masked: bool) -> None:
    """Best-effort RFC 6455 empty close frame (opcode 0x8)."""
    try:
        sock.setblocking(True)
        sock.settimeout(2.0)
        if masked:
            mask = os.urandom(4)
            sock.sendall(b"\x88\x80" + mask)
        else:
            sock.sendall(b"\x88\x00")
    except Exception:
        pass


def _has_ssl_pending(sock: socket.socket) -> bool:
    pending_fn = getattr(sock, "pending", None)
    if callable(pending_fn):
        try:
            return int(pending_fn()) > 0
        except Exception:
            return False
    return False


def _close_ws_pair(client_sock: socket.socket, upstream_sock: socket.socket) -> None:
    _send_ws_close_frame(client_sock, masked=False)
    _send_ws_close_frame(upstream_sock, masked=True)


def _relay_ws_one_socket(src: socket.socket, dst: socket.socket, is_client: bool) -> tuple[int, str | None]:
    try:
        chunk = src.recv(16384)
    except (BlockingIOError, ssl.SSLWantReadError, ssl.SSLWantWriteError):
        return 0, None
    except OSError:
        return 0, ("upstream_error", "client_error")[is_client]
    if not chunk:
        return 0, ("upstream_closed", "client_closed")[is_client]
    try:
        dst.setblocking(True)
        dst.settimeout(5.0)
        dst.sendall(chunk)
        dst.setblocking(False)
    except OSError:
        return 0, ("client_error", "upstream_error")[is_client]
    return len(chunk), None


def _relay_ws_ready_sockets(
    ready: list[socket.socket],
    client_sock: socket.socket,
    upstream_sock: socket.socket,
) -> tuple[int, int, str | None]:
    """Forward one readable batch between client and upstream sockets."""
    bytes_in = bytes_out = 0
    for src in ready:
        is_client = src is client_sock
        dst = upstream_sock if is_client else client_sock
        nbytes, err = _relay_ws_one_socket(src, dst, is_client)
        if err is not None:
            return bytes_in, bytes_out, err
        if is_client:
            bytes_in += nbytes
        else:
            bytes_out += nbytes
    return bytes_in, bytes_out, None


def _wait_ws_ready(client_sock, upstream_sock, timeout_s: float):
    ready = [s for s in (client_sock, upstream_sock) if _has_ssl_pending(s)]
    if ready:
        return ready, None
    try:
        ready, _, _ = select.select([client_sock, upstream_sock], [], [], max(0.05, timeout_s))
        return ready, None
    except (OSError, ValueError):
        return [], "socket_error"


def _ws_timeout_reason(now_m: float, deadline: float, last_activity: float, idle_limit: float) -> str | None:
    if now_m >= deadline:
        return "ttl_expired"
    if now_m - last_activity >= idle_limit:
        return "idle_timeout"
    return None


def proxy_websocket_streams(
    client_sock: socket.socket,
    upstream_sock: socket.socket,
    *,
    initial_upstream_bytes: bytes = b"",
    max_duration_seconds: float = MAX_TTL_SECONDS,
    idle_timeout_seconds: float = 300.0,
) -> dict:
    """Relay raw RFC 6455 WebSocket bytes bidirectionally between browser and KubeVirt.

    Client -> upstream frames remain masked as sent by the client; upstream -> client frames
    remain unmasked as sent by the KubeVirt API server. Enforces both idle timeout and
    session TTL cap, returning byte counters and a deterministic close reason for audit_events.
    """
    bytes_in = 0
    bytes_out = 0
    reason = "closed"
    deadline = time.monotonic() + _positive_finite(max_duration_seconds, "max_duration_seconds", lo=1.0, hi=float(MAX_TTL_SECONDS))
    idle_limit = _positive_finite(idle_timeout_seconds, "idle_timeout_seconds", lo=1.0, hi=float(MAX_TTL_SECONDS))
    last_activity = time.monotonic()

    initial_upstream_bytes and client_sock.sendall(initial_upstream_bytes)
    bytes_out += len(initial_upstream_bytes)

    client_sock.setblocking(False)
    upstream_sock.setblocking(False)

    while True:
        now_m = time.monotonic()
        timeout_reason = _ws_timeout_reason(now_m, deadline, last_activity, idle_limit)
        if timeout_reason is not None:
            reason = timeout_reason
            _close_ws_pair(client_sock, upstream_sock)
            break

        ready, wait_err = _wait_ws_ready(client_sock, upstream_sock, min(0.5, deadline - now_m, idle_limit - (now_m - last_activity)))
        if wait_err:
            reason = wait_err
            break
        if not ready:
            continue

        d_in, d_out, close_reason = _relay_ws_ready_sockets(ready, client_sock, upstream_sock)
        if d_in or d_out:
            bytes_in += d_in
            bytes_out += d_out
            last_activity = time.monotonic()
        if close_reason is not None:
            reason = close_reason
            break

    return {"bytes_in": bytes_in, "bytes_out": bytes_out, "reason": reason}


def kubevirt_subresource_path(org_id: str, project_id: str, resource_id: str, protocol: str) -> str:
    """Return the KubeVirt API WebSocket subresource path for serial or VNC console streaming."""
    if protocol not in ALLOWED_PROTOCOLS:
        raise cp.ControlPlaneError(f"Unsupported console protocol {protocol!r}; expected serial or vnc")
    ns = cozystack_driver.tenant_namespace(org_id, project_id)
    vmi = cozystack_driver._k8s_name(resource_id)
    sub = "console" if protocol == "serial" else "vnc"
    return f"/apis/subresources.kubevirt.io/v1/namespaces/{ns}/virtualmachineinstances/{vmi}/{sub}"


def encode_ws_client_frame(payload: bytes, *, opcode: int = 0x2) -> bytes:
    """Encode a masked RFC 6455 client-to-server WebSocket frame (stdlib-only)."""
    mask = os.urandom(4)
    header = bytearray([0x80 | (opcode & 0x0F)])
    plen = len(payload)
    if plen < 126:
        header.append(0x80 | plen)
    elif plen < 65536:
        header.append(0x80 | 126)
        header.extend(struct.pack("!H", plen))
    else:
        header.append(0x80 | 127)
        header.extend(struct.pack("!Q", plen))
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    return bytes(header) + mask + masked


def _parse_ws_frame_header(buf: bytearray) -> tuple[int, bool, int, int] | None:
    b1, b2 = buf[0], buf[1]
    opcode, masked, plen, pos = b1 & 0x0F, bool(b2 & 0x80), b2 & 0x7F, 2
    if plen == 126:
        if len(buf) < 4:
            return None
        plen, pos = struct.unpack("!H", buf[2:4])[0], 4
    elif plen == 127:
        if len(buf) < 10:
            return None
        plen, pos = struct.unpack("!Q", buf[2:10])[0], 10
    if plen > MAX_WS_FRAME_BYTES:
        raise cp.ControlPlaneError(f"Console WebSocket frame exceeds {MAX_WS_FRAME_BYTES} byte limit")
    return opcode, masked, plen, pos


def decode_ws_frames(buf: bytearray) -> list[tuple[int, bytes]]:
    """Decode zero or more complete RFC 6455 frames from buf, consuming them in place."""
    frames: list[tuple[int, bytes]] = []
    while len(buf) >= 2:
        hdr = _parse_ws_frame_header(buf)
        if hdr is None:
            break
        opcode, masked, plen, pos = hdr
        mask_len = 4 if masked else 0
        if len(buf) < pos + mask_len + plen:
            break
        mask = bytes(buf[pos:pos + 4]) if masked else b""
        pos += mask_len
        data = bytes(buf[pos:pos + plen])
        del buf[:pos + plen]
        if masked:
            data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
        frames.append((opcode, data))
    return frames


def _verify_serial_ws_upgrade(buf: bytearray, ws_key: str) -> None:
    sep = buf.index(b"\r\n\r\n")
    header_text = bytes(buf[:sep]).decode("utf-8", errors="replace")
    del buf[:sep + 4]
    status_line = header_text.splitlines()[0] if header_text else ""
    parts = status_line.split(" ", 2)
    status_code = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
    resp_hdrs = {
        k.strip().lower(): v.strip()
        for ln in header_text.splitlines()[1:]
        if ":" in ln
        for k, v in (ln.split(":", 1),)
    }
    if status_code != 101:
        detail = bytes(buf).decode("utf-8", errors="replace").strip()
        raise cp.ControlPlaneError(f"Console WebSocket upgrade failed (HTTP {status_code}): {detail or status_line}")
    if resp_hdrs.get("sec-websocket-accept", "") != websocket_accept_key(ws_key):
        raise cp.ControlPlaneError("Console WebSocket server returned invalid Sec-WebSocket-Accept")


def _parse_serial_ws_target(api_url: str) -> tuple[str, int, str, bool]:
    raw_api_url = str(api_url or "").strip()
    if not raw_api_url or any(ord(c) < 32 or ord(c) == 127 or c.isspace() for c in raw_api_url):
        raise cp.ControlPlaneError("API URL must not contain whitespace or control characters")
    parsed = urlparse(raw_api_url)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https", "ws", "wss") or not parsed.hostname:
        raise cp.ControlPlaneError(f"Unsupported API URL for serial console: {api_url!r}")
    if parsed.username is not None or parsed.password is not None:
        raise cp.ControlPlaneError("API URL for serial console must not contain embedded credentials")
    use_tls = scheme in ("https", "wss")
    port = parsed.port or (443 if use_tls else 80)
    host_hdr = parsed.hostname if parsed.port is None else f"{parsed.hostname}:{port}"
    return parsed.hostname, port, host_hdr, use_tls


def _read_ws_upgrade_headers(sock: socket.socket) -> bytearray:
    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            raise cp.ControlPlaneError("Console WebSocket closed before upgrade response")
        buf.extend(chunk)
        if len(buf) > 32768:
            raise cp.ControlPlaneError("Console WebSocket upgrade headers too large")
    return buf


def _open_serial_ws_socket(
    api_url: str,
    websocket_path: str,
    *,
    ticket: str,
    bearer_token: str | None,
    connect_timeout: float,
) -> tuple[socket.socket, bytearray]:
    hostname, port, host_hdr, use_tls = _parse_serial_ws_target(api_url)
    raw_sock = socket.create_connection((hostname, port), timeout=connect_timeout)
    try:
        sock = ssl.create_default_context().wrap_socket(raw_sock, server_hostname=hostname) if use_tls else raw_sock
    except Exception:
        try:
            raw_sock.close()
        except OSError:
            pass
        raise

    try:
        ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
        req_lines = [
            f"GET {websocket_path} HTTP/1.1", f"Host: {host_hdr}",
            "Upgrade: websocket", "Connection: Upgrade",
            f"Sec-WebSocket-Key: {ws_key}", "Sec-WebSocket-Version: 13",
            f"Sec-WebSocket-Protocol: {CONSOLE_SUBPROTOCOL}", f"X-Swirl-Console-Ticket: {ticket}",
        ]
        if bearer_token:
            req_lines.append(f"Authorization: Bearer {bearer_token}")
        req_lines.extend(["", ""])
        sock.sendall("\r\n".join(req_lines).encode("ascii"))
        buf = _read_ws_upgrade_headers(sock)
        _verify_serial_ws_upgrade(buf, ws_key)
        return sock, buf
    except Exception:
        try:
            sock.close()
        except OSError:
            pass
        raise


def _enter_raw_tty(in_stream) -> tuple[int | None, bool, object]:
    in_fd = in_stream.fileno() if hasattr(in_stream, "fileno") else None
    is_tty = bool(in_fd is not None and hasattr(in_stream, "isatty") and in_stream.isatty())
    saved_tty = None
    if is_tty:
        try:
            import termios
            import tty
            saved_tty = termios.tcgetattr(in_fd)
            tty.setraw(in_fd)
        except Exception:  # noqa: BLE001
            saved_tty = None
    return in_fd, is_tty, saved_tty


def _restore_tty(in_fd: int | None, saved_tty) -> None:
    if saved_tty is not None and in_fd is not None:
        try:
            import termios
            termios.tcsetattr(in_fd, termios.TCSADRAIN, saved_tty)
        except Exception:  # noqa: BLE001
            pass


def _drain_serial_ws_frames(sock: socket.socket, buf: bytearray, out_stream) -> tuple[int, bool, bool]:
    written = 0
    saw_activity = False
    for opcode, data in decode_ws_frames(buf):
        saw_activity = True
        if opcode in (0x1, 0x2) and data:
            out_stream.write(data)
            out_stream.flush()
            written += len(data)
        elif opcode == 0x9:  # ping -> masked pong
            sock.sendall(encode_ws_client_frame(data, opcode=0xA))
        elif opcode == 0x8:  # close
            return written, saw_activity, True
    return written, saw_activity, False


def _handle_serial_ws_read(sock: socket.socket, buf: bytearray, out_stream) -> tuple[int, bool, bool, bool]:
    """Read available WebSocket bytes and drain frames. Returns (wrote, active, closed, want_retry)."""
    try:
        chunk = sock.recv(16384)
    except (BlockingIOError, ssl.SSLWantReadError, ssl.SSLWantWriteError):
        return 0, False, False, True
    if not chunk:
        return 0, False, True, False
    buf.extend(chunk)
    if len(buf) > MAX_WS_FRAME_BYTES + 65536:
        raise cp.ControlPlaneError("Console WebSocket receive buffer exceeded frame size limit")
    wrote, active, closed = _drain_serial_ws_frames(sock, buf, out_stream)
    return wrote, active, closed, False


def _select_serial_ready(sock: socket.socket, in_fd, stdin_open: bool, eof_at: float | None, now_mono: float, last_activity: float, idle_timeout: float) -> list:
    pending = getattr(sock, "pending", None)
    if callable(pending) and pending() > 0:
        return [sock]
    watch = [sock] + ([in_fd] if stdin_open else [])
    wait_s = 0.1 if eof_at is not None else min(0.5, max(0.05, idle_timeout - (now_mono - last_activity)))
    ready, _, _ = select.select(watch, [], [], wait_s)
    return ready


def _handle_serial_stdin_read(
    sock: socket.socket,
    in_fd: int,
    is_tty: bool,
) -> tuple[int, bool, bool]:
    """Read local stdin and forward as a binary WS frame. Returns (bytes_sent, hit_eof, escaped)."""
    data = os.read(in_fd, 4096)
    if not data:
        return 0, True, False
    if is_tty and b"\x1d" in data:  # Ctrl+] local escape
        return 0, False, True
    sock.sendall(encode_ws_client_frame(data, opcode=0x2))
    return len(data), False, False


def _drain_initial_serial_buf(sock: socket.socket, buf: bytearray, out_stream) -> tuple[int, bool, bool]:
    if not buf:
        return 0, False, False
    return _drain_serial_ws_frames(sock, buf, out_stream)


def _check_serial_loop_timeout(
    now_mono: float,
    last_activity: float,
    idle_timeout: float,
    eof_at: float | None,
    eof_drain_seconds: float,
) -> str | None:
    if now_mono - last_activity > idle_timeout:
        return "idle_timeout"
    if eof_at is not None and now_mono - eof_at >= eof_drain_seconds:
        return "stdin_eof"
    return None


def _close_serial_ws_gracefully(sock: socket.socket) -> None:
    try:
        sock.sendall(encode_ws_client_frame(b"", opcode=0x8))
    except OSError:
        pass


def _step_serial_stdin(sock: socket.socket, in_fd: int | None, is_tty: bool, state: dict) -> str | None:
    sent, hit_eof, escaped = _handle_serial_stdin_read(sock, in_fd, is_tty)
    if hit_eof:
        state["stdin_open"] = False
        state["eof_at"] = time.monotonic()
        return None
    if escaped:
        return "escape"
    state["bytes_in"] += sent
    state["last_activity"] = time.monotonic()
    return None


def _step_serial_ready(
    sock: socket.socket,
    buf: bytearray,
    out_stream,
    in_fd: int | None,
    is_tty: bool,
    ready: list,
    state: dict,
) -> str | None:
    if sock in ready:
        wrote, active, closed, want_retry = _handle_serial_ws_read(sock, buf, out_stream)
        if want_retry:
            return None
        state["bytes_out"] += wrote
        if active:
            state["last_activity"] = time.monotonic()
        if closed:
            return "server_closed"
    if state["stdin_open"] and in_fd in ready:
        return _step_serial_stdin(sock, in_fd, is_tty, state)
    return None


def _run_serial_console_loop(
    sock: socket.socket,
    buf: bytearray,
    *,
    in_stream,
    out_stream,
    idle_timeout: float,
    eof_drain_seconds: float,
) -> dict:
    in_fd, is_tty, saved_tty = _enter_raw_tty(in_stream)
    state: dict = {
        "bytes_in": 0,
        "bytes_out": 0,
        "stdin_open": in_fd is not None,
        "eof_at": None,
        "last_activity": time.monotonic(),
    }
    reason = "closed"

    try:
        wrote, active, closed = _drain_initial_serial_buf(sock, buf, out_stream)
        state["bytes_out"] += wrote
        if active:
            state["last_activity"] = time.monotonic()
        if closed:
            return {"bytes_in": 0, "bytes_out": state["bytes_out"], "reason": "server_closed"}
        while True:
            now_mono = time.monotonic()
            stop_reason = _check_serial_loop_timeout(
                now_mono, state["last_activity"], idle_timeout, state["eof_at"], eof_drain_seconds
            )
            if stop_reason is not None:
                reason = stop_reason
                break
            ready = _select_serial_ready(
                sock, in_fd, state["stdin_open"], state["eof_at"], now_mono, state["last_activity"], idle_timeout
            )
            step_reason = _step_serial_ready(sock, buf, out_stream, in_fd, is_tty, ready, state)
            if step_reason is not None:
                reason = step_reason
                break
        _close_serial_ws_gracefully(sock)
    finally:
        _restore_tty(in_fd, saved_tty)
    return {"bytes_in": state["bytes_in"], "bytes_out": state["bytes_out"], "reason": reason}


def connect_serial_console(
    api_url: str,
    websocket_path: str,
    *,
    ticket: str,
    bearer_token: str | None = None,
    stdin_stream=None,
    stdout_stream=None,
    connect_timeout: float = 10.0,
    idle_timeout: float = 300.0,
    eof_drain_seconds: float = 1.0,
) -> dict:
    """Connect an interactive/piped serial console over RFC 6455 WebSocket (zero external deps)."""
    if not ticket or not str(ticket).startswith("swirl_con_") or any(ord(c) < 32 or ord(c) == 127 or c.isspace() for c in str(ticket)):
        raise cp.ControlPlaneError("Invalid console ticket format")
    if (
        not isinstance(websocket_path, str) or not websocket_path.startswith("/")
        or "?" in websocket_path or any(ord(c) < 32 or ord(c) == 127 or c.isspace() for c in websocket_path)
    ):
        raise cp.ControlPlaneError("Console WebSocket path must be a single clean path without query parameters or control characters")
    if bearer_token is not None and any(ord(c) < 32 or ord(c) == 127 for c in str(bearer_token)):
        raise cp.ControlPlaneError("Bearer token must not contain control characters")

    connect_timeout = _positive_finite(connect_timeout, "connect_timeout", lo=0.5, hi=60.0)
    idle_timeout = _positive_finite(idle_timeout, "idle_timeout", lo=1.0, hi=float(MAX_TTL_SECONDS))
    eof_drain_seconds = _positive_finite(eof_drain_seconds, "eof_drain_seconds", lo=0.0, hi=60.0)
    sock, buf = _open_serial_ws_socket(
        api_url, websocket_path, ticket=ticket, bearer_token=bearer_token, connect_timeout=connect_timeout,
    )
    try:
        return _run_serial_console_loop(
            sock, buf,
            in_stream=stdin_stream if stdin_stream is not None else sys.stdin.buffer,
            out_stream=stdout_stream if stdout_stream is not None else sys.stdout.buffer,
            idle_timeout=idle_timeout, eof_drain_seconds=eof_drain_seconds,
        )
    finally:
        try:
            sock.close()
        except OSError:
            pass

CONSOLE_SESSION_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS console_sessions (
    id TEXT PRIMARY KEY,
    resource_id TEXT NOT NULL,
    org_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    protocol TEXT NOT NULL,
    actor TEXT NOT NULL,
    role TEXT NOT NULL,
    ticket_hash TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    redeemed_at TEXT,
    closed_at TEXT
);
"""


def ensure_console_session_schema(plane) -> None:
    plane.conn.executescript(CONSOLE_SESSION_SCHEMA_SQL)


def _hash_ticket(ticket: str) -> str:
    return hashlib.sha256(ticket.encode("utf-8")).hexdigest()


def _validate_console_vm_target(plane, resource_id: str, protocol: str, ttl_seconds: int, actor: str, role: str, tag_scope, allowed_actions, now) -> dict:
    if protocol not in ALLOWED_PROTOCOLS:
        raise cp.ControlPlaneError(f"Unsupported console protocol {protocol!r}; expected serial or vnc")
    if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int) or not (MIN_TTL_SECONDS <= ttl_seconds <= MAX_TTL_SECONDS):
        raise cp.ControlPlaneError(f"ttl_seconds must be between {MIN_TTL_SECONDS} and {MAX_TTL_SECONDS}")
    row = plane.conn.execute(
        "SELECT * FROM resources WHERE id=? AND kind='vm' AND deleted_at IS NULL",
        (resource_id,),
    ).fetchone()
    if row is None:
        raise cp.NotFoundError(f"VM {resource_id!r} not found")
    vm = plane._row_to_resource(row)
    plane._check_not_suspended(vm["org_id"])
    plane._enforce(
        actor, role, "resource.update", vm["org_id"], vm["project_id"],
        resource_id=resource_id, tags=vm["tags"],
        tag_scope=tag_scope, allowed_actions=allowed_actions, now=now,
    )
    if vm["actual_state"] != "running":
        raise cp.ControlPlaneError(
            f"Cannot open {protocol} console for VM {resource_id!r} in state {vm['actual_state']!r}"
        )
    return vm


def open_console_session(
    plane,
    resource_id: str,
    *,
    protocol: str = "serial",
    ttl_seconds: int = 600,
    actor: str = "developer",
    role: str = "developer",
    tag_scope=None,
    allowed_actions=None,
    now=None,
) -> dict:
    """Create a single-use hashed serial/VNC console ticket for a running VM."""
    ensure_console_session_schema(plane)
    vm = _validate_console_vm_target(plane, resource_id, protocol, ttl_seconds, actor, role, tag_scope, allowed_actions, now)

    current = cp.utcnow(now)
    created_at = cp.iso(current)
    expires_at = cp.iso(current + timedelta(seconds=ttl_seconds))
    session_id = cp.new_id("con")
    ticket = f"swirl_con_{secrets.token_hex(24)}"
    ticket_hash = _hash_ticket(ticket)

    plane.conn.execute("BEGIN IMMEDIATE")
    try:
        plane.conn.execute(
            """INSERT INTO console_sessions
               (id, resource_id, org_id, project_id, protocol, actor, role,
                ticket_hash, status, created_at, expires_at, redeemed_at, closed_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'issued', ?, ?, NULL, NULL)""",
            (
                session_id, resource_id, vm["org_id"], vm["project_id"],
                protocol, actor, role, ticket_hash, created_at, expires_at,
            ),
        )
        meta = {
            "session_id": session_id,
            "resource_id": resource_id,
            "protocol": protocol,
            "websocket_path": f"/v1/vms/{resource_id}/console/{protocol}",
            "auth_header": "X-Swirl-Console-Ticket",
            "subprotocol": CONSOLE_SUBPROTOCOL,
            "expires_at": expires_at,
            "status": "issued",
        }
        plane._record_audit(
            actor, role, "vm.console.open", vm["org_id"], vm["project_id"],
            resource_id, None, meta, "allowed", f"{protocol} console ticket issued", now,
        )
        plane.conn.execute("COMMIT")
        return {"session": meta, "ticket": ticket}
    except Exception:
        plane.conn.execute("ROLLBACK")
        raise


def _load_valid_console_ticket(
    plane,
    ticket: str,
    expected_resource_id: str | None,
    expected_protocol: str | None,
    current,
):
    if not ticket or not str(ticket).startswith("swirl_con_"):
        raise cp.AuthorizationError("Invalid console ticket format")

    digest = _hash_ticket(str(ticket))
    row = plane.conn.execute("SELECT * FROM console_sessions WHERE ticket_hash=?", (digest,)).fetchone()
    if row is None:
        raise cp.AuthorizationError("Unknown console ticket")
    if expected_resource_id is not None and row["resource_id"] != expected_resource_id:
        raise cp.AuthorizationError("Console ticket does not match target VM")
    if expected_protocol is not None and row["protocol"] != expected_protocol:
        raise cp.AuthorizationError("Console ticket does not match requested protocol")
    if row["status"] != "issued" or row["redeemed_at"] is not None:
        raise cp.AuthorizationError("Console ticket already used or closed")
    plane._check_not_suspended(row["org_id"])

    if cp.parse_iso(row["expires_at"]) <= current:
        plane.conn.execute(
            "UPDATE console_sessions SET status='expired' WHERE id=?",
            (row["id"],),
        )
        plane.conn.commit()
        raise cp.AuthorizationError("Console ticket has expired")
    return row


def redeem_console_ticket(
    plane,
    ticket: str,
    *,
    expected_resource_id: str | None = None,
    expected_protocol: str | None = None,
    now=None,
) -> dict:
    """Atomically redeem a single-use console ticket for an active browser session."""
    ensure_console_session_schema(plane)
    current = cp.utcnow(now)
    row = _load_valid_console_ticket(plane, ticket, expected_resource_id, expected_protocol, current)

    ts = cp.iso(current)
    plane.conn.execute("BEGIN IMMEDIATE")
    try:
        updated = plane.conn.execute(
            "UPDATE console_sessions SET status='connected', redeemed_at=? WHERE id=? AND status='issued'",
            (ts, row["id"]),
        ).rowcount
        if updated != 1:
            raise cp.AuthorizationError("Console ticket already redeemed")
        plane._record_audit(
            row["actor"], row["role"], "vm.console.connect",
            row["org_id"], row["project_id"], row["resource_id"],
            {"status": "issued"}, {"session_id": row["id"], "protocol": row["protocol"], "status": "connected"},
            "allowed", f"{row['protocol']} console connected", now,
        )
        plane.conn.execute("COMMIT")
        return {
            "session_id": row["id"],
            "resource_id": row["resource_id"],
            "org_id": row["org_id"],
            "project_id": row["project_id"],
            "protocol": row["protocol"],
            "kubevirt_subresource": kubevirt_subresource_path(
                row["org_id"], row["project_id"], row["resource_id"], row["protocol"]
            ),
            "actor": row["actor"],
            "role": row["role"],
            "expires_at": row["expires_at"],
            "status": "connected",
            "redeemed_at": ts,
        }
    except Exception:
        plane.conn.execute("ROLLBACK")
        raise


def close_console_session(plane, session_id: str, *, actor: str = "developer", role: str = "developer",
                          reason: str = "closed", now=None) -> dict:
    """Close an active or issued console session and log total session duration."""
    ensure_console_session_schema(plane)
    row = plane.conn.execute("SELECT * FROM console_sessions WHERE id=?", (session_id,)).fetchone()
    if row is None:
        raise cp.NotFoundError(f"Console session {session_id!r} not found")
    plane._enforce(actor, role, "resource.update", row["org_id"], row["project_id"],
                   resource_id=row["resource_id"], now=now)

    current = cp.utcnow(now)
    ts = cp.iso(current)
    duration_seconds = 0
    if row["redeemed_at"]:
        duration_seconds = max(0, int((current - cp.parse_iso(row["redeemed_at"])).total_seconds()))

    plane.conn.execute("BEGIN IMMEDIATE")
    try:
        plane.conn.execute(
            "UPDATE console_sessions SET status='closed', closed_at=? WHERE id=?",
            (ts, session_id),
        )
        summary = {
            "session_id": session_id,
            "resource_id": row["resource_id"],
            "protocol": row["protocol"],
            "status": "closed",
            "duration_seconds": duration_seconds,
            "closed_at": ts,
            "reason": reason,
        }
        plane._record_audit(
            actor, role, "vm.console.close",
            row["org_id"], row["project_id"], row["resource_id"],
            {"status": row["status"]}, summary, "allowed", reason, now,
        )
        plane.conn.execute("COMMIT")
        return summary
    except Exception:
        plane.conn.execute("ROLLBACK")
        raise
