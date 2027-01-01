"""Interactive educational web dashboard, Control REST API, and Prometheus /metrics endpoint."""

from __future__ import annotations

import hmac
import json
import os
import threading
from dataclasses import asdict
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from .gateway import TlsGatewayClient
from .killswitch import KillSwitchController
from .upstream_service import SimulatedUpstreamService, UpstreamMode

STATIC_DIR = Path(__file__).resolve().parent / "static"

SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; "
        "img-src 'self' data:; frame-ancestors 'none'; base-uri 'self'"
    ),
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Cache-Control": "no-store",
}

_CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
}

# Bind addresses that keep the control plane local-only.
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})


def _is_external_bind(host: str) -> bool:
    """True when binding would expose the control plane beyond the local machine."""
    normalized = (host or "").strip().lower()
    # "", "0.0.0.0", and "::" all bind every interface.
    return normalized not in _LOOPBACK_HOSTS


class ControlPlaneServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        *,
        controller: KillSwitchController,
        gateway: TlsGatewayClient,
        upstream: SimulatedUpstreamService,
        admin_token: str | None = None,
    ) -> None:
        self.controller = controller
        self.gateway = gateway
        self.upstream = upstream
        env_token = os.environ.get("TLS_KILLSWITCH_ADMIN_TOKEN", "")
        self.admin_token = env_token if admin_token is None else admin_token
        self.require_admin_token = (
            os.environ.get("TLS_KILLSWITCH_REQUIRE_ADMIN_TOKEN", "").strip().lower()
            in {"1", "true", "yes", "on"}
        )
        if _is_external_bind(server_address[0]) and not self.admin_token:
            message = (
                f"Refusing to start an unauthenticated control plane on external bind "
                f"address '{server_address[0]}'. Set TLS_KILLSWITCH_ADMIN_TOKEN to a "
                f"strong random secret, or bind to 127.0.0.1."
            )
            if self.require_admin_token:
                raise RuntimeError(message)
            import sys

            print(
                f"WARNING: {message} "
                "Any network peer can trip/restore the kill switch without credentials.",
                file=sys.stderr,
            )
        super().__init__(server_address, _ControlHandler)


class _ControlHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_bytes(self, status: int, content_type: str, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for k, v in SECURITY_HEADERS.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, indent=2).encode("utf-8")
        self._send_bytes(status, "application/json; charset=utf-8", body)

    def _read_json_body(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length <= 0:
            return {}
        if length > 65536:
            raise ValueError("Request payload too large.")
        raw = self.rfile.read(length).decode("utf-8")
        parsed = json.loads(raw) if raw.strip() else {}
        if not isinstance(parsed, dict):
            raise ValueError("JSON body must be an object.")
        return parsed

    def _check_auth(self) -> bool:
        server: ControlPlaneServer = self.server  # type: ignore[assignment]
        if not server.admin_token:
            return True
        auth_header = self.headers.get("Authorization", "")
        expected = f"Bearer {server.admin_token}"
        if hmac.compare_digest(auth_header, expected):
            return True
        self._send_json(
            HTTPStatus.UNAUTHORIZED,
            {"error": "Unauthorized. Supply Authorization: Bearer <TLS_KILLSWITCH_ADMIN_TOKEN>."},
        )
        return False

    def _status_payload(self) -> dict[str, Any]:
        server: ControlPlaneServer = self.server  # type: ignore[assignment]
        snap = server.controller.snapshot()
        snap["upstream_mode"] = server.upstream.mode.value
        snap["upstream_port"] = server.upstream.port
        snap["auth_required"] = bool(server.admin_token)
        snap["flags_document"] = server.controller.flag_provider.get_raw_document()
        return snap

    def _serve_static(self, rel_name: str) -> None:
        target = (STATIC_DIR / rel_name).resolve()
        try:
            target.relative_to(STATIC_DIR.resolve())
        except ValueError:
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "Forbidden"})
            return
        if not target.is_file():
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
            return
        ctype = _CONTENT_TYPES.get(target.suffix.lower(), "application/octet-stream")
        self._send_bytes(HTTPStatus.OK, ctype, target.read_bytes())

    def do_GET(self) -> None:  # noqa: N802
        server: ControlPlaneServer = self.server  # type: ignore[assignment]
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/" or path == "/index.html":
            self._serve_static("index.html")
            return
        if path in ("/styles.css", "/app.js"):
            self._serve_static(path.lstrip("/"))
            return
        if path == "/metrics":
            body = server.controller.render_prometheus_metrics().encode("utf-8")
            self._send_bytes(HTTPStatus.OK, "text/plain; version=0.0.4; charset=utf-8", body)
            return
        if path == "/api/v1/status":
            self._send_json(HTTPStatus.OK, self._status_payload())
            return
        if path == "/api/v1/audit":
            # The audit trail records actors, reasons, and ticket ids; protect it
            # with the same Bearer token gate used for mutating endpoints.
            if not self._check_auth():
                return
            query = parse_qs(parsed.query)
            limit = min(200, max(1, int(query.get("limit", ["40"])[0])))
            verification = server.controller.audit_logger.verify()
            self._send_json(
                HTTPStatus.OK,
                {
                    "verification": asdict(verification),
                    "events": server.controller.audit_logger.tail(limit=limit),
                },
            )
            return
        self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown route: {path}"})

    def do_POST(self) -> None:  # noqa: N802
        server: ControlPlaneServer = self.server  # type: ignore[assignment]
        if not self._check_auth():
            return

        path = urlparse(self.path).path
        try:
            body = self._read_json_body()
        except (json.JSONDecodeError, ValueError) as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"Invalid JSON: {exc}"})
            return

        if path == "/api/v1/request":
            resp = server.gateway.send_request()
            self._send_json(HTTPStatus.OK, {"request": asdict(resp), "status": self._status_payload()})
            return

        if path == "/api/v1/upstream/mode":
            raw_mode = str(body.get("mode", "")).strip()
            try:
                mode = UpstreamMode(raw_mode)
            except ValueError:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"error": f"Invalid mode '{raw_mode}'. Use 'tls13_healthy' or 'tls13_broken'."},
                )
                return
            server.upstream.set_mode(mode)
            server.controller.audit_logger.record(
                event_type="UPSTREAM_MODE_CHANGED",
                actor=str(body.get("actor") or "operator"),
                reason=f"Simulated upstream dependency switched to '{mode.value}'.",
                previous_state=server.controller.state.value,
                new_state=server.controller.state.value,
                upstream_target=f"localhost:{server.upstream.port}",
                metadata={"upstream_mode": mode.value},
            )
            self._send_json(HTTPStatus.OK, {"upstream_mode": mode.value, "status": self._status_payload()})
            return

        if path == "/api/v1/killswitch/trip":
            reason = str(body.get("reason") or "Manual kill switch activation via dashboard API.")
            actor = str(body.get("actor") or "operator")
            ticket_id = str(body.get("ticket_id") or "INC-DEMO")
            result = server.controller.trip(reason=reason, actor=actor, ticket_id=ticket_id)
            self._send_json(HTTPStatus.OK, {"result": result, "status": self._status_payload()})
            return

        if path == "/api/v1/killswitch/probe":
            probe = server.controller.run_canary_probe(
                host=server.upstream.host,
                port=server.upstream.port,
                server_hostname="localhost",
            )
            self._send_json(HTTPStatus.OK, {"probe": asdict(probe), "status": self._status_payload()})
            return

        if path == "/api/v1/killswitch/restore":
            reason = str(body.get("reason") or "TLS 1.3 reintroduced after passing canary health checks.")
            actor = str(body.get("actor") or "operator")
            ticket_id = str(body.get("ticket_id") or "CHG-DEMO")
            force = bool(body.get("force", False))
            try:
                result = server.controller.reintroduce_tls13(
                    actor=actor,
                    reason=reason,
                    ticket_id=ticket_id,
                    force=force,
                )
            except RuntimeError as exc:
                self._send_json(HTTPStatus.CONFLICT, {"error": str(exc), "status": self._status_payload()})
                return
            self._send_json(HTTPStatus.OK, {"result": result, "status": self._status_payload()})
            return

        if path == "/api/v1/policy/test-guardrail":
            scenario = str(body.get("scenario", "")).strip()
            actor = str(body.get("actor") or "operator")
            try:
                result = server.controller.test_policy_guardrail(scenario, actor=actor)
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc), "status": self._status_payload()})
                return
            self._send_json(HTTPStatus.OK, {"guardrail": result, "status": self._status_payload()})
            return

        if path == "/api/v1/demo/reset":
            actor = str(body.get("actor") or "operator")
            reason = str(body.get("reason") or "Interactive demo session reset to TLS 1.3 baseline.")
            server.upstream.set_mode(UpstreamMode.TLS13_HEALTHY)
            result = server.controller.reset_session(actor=actor, reason=reason)
            self._send_json(
                HTTPStatus.OK,
                {
                    "reset": result,
                    "upstream_mode": server.upstream.mode.value,
                    "status": self._status_payload(),
                },
            )
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown route: {path}"})


def start_control_server_in_thread(
    *,
    host: str,
    port: int,
    controller: KillSwitchController,
    gateway: TlsGatewayClient,
    upstream: SimulatedUpstreamService,
    admin_token: str | None = None,
) -> tuple[ControlPlaneServer, threading.Thread]:
    server = ControlPlaneServer(
        (host, port),
        controller=controller,
        gateway=gateway,
        upstream=upstream,
        admin_token=admin_token,
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread
