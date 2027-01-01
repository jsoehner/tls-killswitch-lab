"""Integration tests for the educational web dashboard, REST API, metrics, and security headers."""

from __future__ import annotations

import json
import re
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

            # Status includes flags_document and upstream metadata consistently
            _, _, status_raw = _http(f"{base}/api/v1/status")
            status_payload = json.loads(status_raw)
            assert status_payload["upstream_mode"] == "tls13_healthy"
            assert status_payload["upstream_port"] == upstream.port
            assert status_payload["auth_required"] is False
            assert "flags" in status_payload["flags_document"]

            # Live request
            _, _, req_body = _http(f"{base}/api/v1/request", method="POST", body={})
            req_data = json.loads(req_body)
            assert req_data["request"]["protocol"] == "TLSv1.3"
            assert req_data["status"]["upstream_mode"] == "tls13_healthy"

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

            with pytest.raises(urllib.error.HTTPError) as exc_info:
                _http(f"{base}/api/v1/policy/test-guardrail", method="POST", body={"scenario": "tls10"})
            assert exc_info.value.code == 401

            with pytest.raises(urllib.error.HTTPError) as exc_info:
                _http(f"{base}/api/v1/demo/reset", method="POST", body={})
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


def test_audit_endpoint_requires_bearer_token_when_configured(tmp_path: Path) -> None:
    """Regression: the audit trail must not leak without credentials when a token is set."""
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
            admin_token="audit-guard-token",
        )
        base = f"http://127.0.0.1:{server.server_address[1]}"
        try:
            # Unauthenticated audit reads are rejected...
            with pytest.raises(urllib.error.HTTPError) as exc_info:
                _http(f"{base}/api/v1/audit?limit=10")
            assert exc_info.value.code == 401

            # ...while authenticated reads succeed.
            status, _, raw = _http(
                f"{base}/api/v1/audit?limit=10",
                headers={"Authorization": "Bearer audit-guard-token"},
            )
            assert status == 200
            payload = json.loads(raw)
            assert payload["verification"]["valid"] is True

            # Status/metrics remain bootstrappable without a token (dashboard flow).
            status, _, _ = _http(f"{base}/api/v1/status")
            assert status == 200
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3.0)


def test_require_admin_token_refuses_external_bind_without_token(tmp_path: Path, monkeypatch) -> None:
    """Regression: an unauthenticated control plane must not bind external interfaces."""
    pki = ensure_ephemeral_pki(tmp_path / "certs")
    fp = FileBackedKillSwitchProvider(tmp_path / "flags.json")
    audit = HashChainedAuditLogger(tmp_path / "audit.jsonl")
    monkeypatch.setenv("TLS_KILLSWITCH_REQUIRE_ADMIN_TOKEN", "1")

    with SimulatedUpstreamService(cert_file=pki.server_cert, key_file=pki.server_key, port=0) as upstream:
        controller = KillSwitchController(
            ca_cert=pki.ca_cert,
            flag_provider=fp,
            audit_logger=audit,
            upstream_target=f"localhost:{upstream.port}",
        )
        gateway = TlsGatewayClient(controller, "127.0.0.1", upstream.port)
        with pytest.raises(RuntimeError, match="TLS_KILLSWITCH_ADMIN_TOKEN"):
            start_control_server_in_thread(
                host="0.0.0.0",
                port=0,
                controller=controller,
                gateway=gateway,
                upstream=upstream,
                admin_token="",
            )

        # Loopback binds remain allowed without a token (local demo default).
        server, thread = start_control_server_in_thread(
            host="127.0.0.1",
            port=0,
            controller=controller,
            gateway=gateway,
            upstream=upstream,
            admin_token="",
        )
        try:
            assert server.admin_token in ("", None)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3.0)


def test_guardrail_tester_and_demo_reset(tmp_path: Path) -> None:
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
            # Exercise all 5 downgrade guardrail scenarios
            scenarios = ("tls10", "tls11", "static_rsa", "cbc_sha1", "rc4_export")
            for idx, scenario in enumerate(scenarios, start=1):
                code, _, raw = _http(
                    f"{base}/api/v1/policy/test-guardrail",
                    method="POST",
                    body={"scenario": scenario},
                )
                assert code == 200
                payload = json.loads(raw)
                assert payload["guardrail"]["blocked"] is True
                assert payload["guardrail"]["scenario"] == scenario
                assert payload["guardrail"]["policy_blocks_total"] == idx

            # Unknown scenario returns 400
            with pytest.raises(urllib.error.HTTPError) as exc_info:
                _http(f"{base}/api/v1/policy/test-guardrail", method="POST", body={"scenario": "invalid"})
            assert exc_info.value.code == 400

            # Break upstream + trip + reset restores clean state while preserving audit chain
            _http(f"{base}/api/v1/upstream/mode", method="POST", body={"mode": "tls13_broken"})
            _http(f"{base}/api/v1/killswitch/trip", method="POST", body={"reason": "trip before reset"})
            code, _, reset_raw = _http(f"{base}/api/v1/demo/reset", method="POST", body={})
            assert code == 200
            reset_payload = json.loads(reset_raw)
            assert reset_payload["upstream_mode"] == "tls13_healthy"
            assert reset_payload["status"]["state"] == "TLS13_ENFORCED"
            assert reset_payload["status"]["consecutive_failures"] == 0
            assert reset_payload["status"]["consecutive_canary_passes"] == 0
            assert reset_payload["status"]["audit_chain"]["valid"] is True

            _, _, audit_raw = _http(f"{base}/api/v1/audit?limit=50")
            audit_payload = json.loads(audit_raw)
            assert audit_payload["verification"]["valid"] is True
            event_types = {ev["event_type"] for ev in audit_payload["events"]}
            assert "POLICY_VIOLATION_BLOCKED" in event_types
            assert "DEMO_SESSION_RESET" in event_types
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3.0)


def test_static_assets_csp_strict_compliance(tmp_path: Path) -> None:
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
            html_status, _, html = _http(f"{base}/")
            css_status, _, css = _http(f"{base}/styles.css")
            js_status, _, js = _http(f"{base}/app.js")
            assert html_status == 200
            assert css_status == 200 and len(css) > 100
            assert js_status == 200 and len(js) > 100

            # Presenter overlay dialog elements exist in console HTML
            for required_id in (
                'id="tour-overlay"',
                'id="tour-dialog"',
                'id="tour-pace"',
                'id="btn-tour-pause"',
                'id="btn-tour-next"',
                'id="tour-problem-box"',
                'id="tour-solution-box"',
                'id="btn-overlay-toggle"',
            ):
                assert required_id in html

            # No inline <style> tags, no inline <script> body, no style= or on*= attributes
            assert re.search(r"<style\b", html, flags=re.IGNORECASE) is None
            inline_scripts = re.findall(r"<script\b[^>]*>(.*?)</script>", html, flags=re.IGNORECASE | re.DOTALL)
            assert all(body.strip() == "" for body in inline_scripts)
            assert re.search(r"\bstyle\s*=", html, flags=re.IGNORECASE) is None
            assert re.search(r"\bon[a-z]+\s*=", html, flags=re.IGNORECASE) is None

            # No DOM style property mutations in app.js
            assert ".style." not in js
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3.0)
