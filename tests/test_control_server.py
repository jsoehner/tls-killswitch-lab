"""Integration tests for the educational web dashboard, REST API, metrics, and security headers."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from tls_killswitch.audit_log import HashChainedAuditLogger
from tls_killswitch.certs import ensure_ephemeral_pki
from tls_killswitch.control_server import start_control_server_in_thread
from tls_killswitch.flag_provider import FileBackedKillSwitchProvider
from tls_killswitch.gateway import TlsGatewayClient
from tls_killswitch.killswitch import KillSwitchController
from tls_killswitch.upstream_service import SimulatedUpstreamService


def _http(url: str, method: str = "GET", body: dict | None = None, headers: dict | None = None):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req_headers = dict(headers or {})
    if data is not None:
        req_headers.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    with urllib.request.urlopen(req, timeout=5) as resp:
        return resp.status, dict(resp.headers), resp.read().decode("utf-8")


def test_security_headers_metrics_and_api_lifecycle(tmp_path: Path) -> None:
    pki = ensure_ephemeral_pki(tmp_path / "certs")
    fp = FileBackedKillSwitchProvider(tmp_path / "flags.json")
    audit = HashChainedAuditLogger(tmp_path / "audit.jsonl")

    with SimulatedUpstreamService(cert_file=pki.server_cert, key_file=pki.server_key, port=0) as upstream:
        controller = KillSwitchController(
            ca_cert=pki.ca_cert,
            flag_provider=fp,
            audit_logger=audit,
            upstream_target=f"localhost:{upstream.port}",
        )
        gateway = TlsGatewayClient(controller, "127.0.0.1", upstream.port)
        server, thread = start_control_server_in_thread(
            host="127.0.0.1",
            port=0,
            controller=controller,
            gateway=gateway,
            upstream=upstream,
            admin_token="",
        )
        base = f"http://127.0.0.1:{server.server_address[1]}"
        try:
            # Dashboard HTML + security headers
            status, headers, html = _http(f"{base}/")
            assert status == 200
            assert "TLS 1.3 Kill Switch Lab" in html
            lower_headers = {k.lower(): v for k, v in headers.items()}
            assert "content-security-policy" in lower_headers
            assert lower_headers["x-frame-options"] == "DENY"
            assert lower_headers["x-content-type-options"] == "nosniff"
            assert "max-age=31536000" in lower_headers["strict-transport-security"]

            # Live request
            _, _, req_body = _http(f"{base}/api/v1/request", method="POST", body={})
            assert json.loads(req_body)["request"]["protocol"] == "TLSv1.3"

            # Trip + verify fallback request
            _http(f"{base}/api/v1/killswitch/trip", method="POST", body={"reason": "test trip"})
            _, _, fb_body = _http(f"{base}/api/v1/request", method="POST", body={})
            fb_req = json.loads(fb_body)["request"]
            assert fb_req["ok"] is True
            assert fb_req["protocol"] == "TLSv1.2"
            assert fb_req["pfs_verified"] is True

            # Prometheus metrics
            _, _, metrics = _http(f"{base}/metrics")
            assert "tls_killswitch_fallback_active 1" in metrics
            assert "tls_killswitch_audit_chain_valid 1" in metrics
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3.0)


def test_optional_bearer_token_guard(tmp_path: Path) -> None:
    pki = ensure_ephemeral_pki(tmp_path / "certs")
    fp = FileBackedKillSwitchProvider(tmp_path / "flags.json")
    audit = HashChainedAuditLogger(tmp_path / "audit.jsonl")

    with SimulatedUpstreamService(cert_file=pki.server_cert, key_file=pki.server_key, port=0) as upstream:
        controller = KillSwitchController(
            ca_cert=pki.ca_cert,
            flag_provider=fp,
            audit_logger=audit,
            upstream_target=f"localhost:{upstream.port}",
        )
        gateway = TlsGatewayClient(controller, "127.0.0.1", upstream.port)
        server, thread = start_control_server_in_thread(
            host="127.0.0.1",
            port=0,
            controller=controller,
            gateway=gateway,
            upstream=upstream,
            admin_token="ephemeral-test-token",
        )
        base = f"http://127.0.0.1:{server.server_address[1]}"
        try:
            with pytest.raises(urllib.error.HTTPError) as exc_info:
                _http(f"{base}/api/v1/killswitch/trip", method="POST", body={"reason": "no auth"})
            assert exc_info.value.code == 401

            status, _, _ = _http(
                f"{base}/api/v1/killswitch/trip",
                method="POST",
                body={"reason": "with auth"},
                headers={"Authorization": "Bearer ephemeral-test-token"},
            )
            assert status == 200
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3.0)
