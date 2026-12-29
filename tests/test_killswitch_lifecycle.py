"""End-to-end real-socket TLS 1.3 kill-switch lifecycle tests."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

import pytest

from tls_killswitch.audit_log import HashChainedAuditLogger
from tls_killswitch.certs import ensure_ephemeral_pki
from tls_killswitch.flag_provider import FileBackedKillSwitchProvider
from tls_killswitch.gateway import TlsGatewayClient
from tls_killswitch.killswitch import KillSwitchController, KillSwitchState
from tls_killswitch.upstream_service import SimulatedUpstreamService, UpstreamMode


def test_full_six_stage_real_wire_lifecycle(tmp_path: Path) -> None:
    pki = ensure_ephemeral_pki(tmp_path / "certs", key_algorithm="ecdsa-p384")
    flags_path = tmp_path / "flags.json"
    audit_path = tmp_path / "audit.jsonl"

    fp = FileBackedKillSwitchProvider(flags_path)
    audit = HashChainedAuditLogger(audit_path)

    with SimulatedUpstreamService(
        cert_file=pki.server_cert,
        key_file=pki.server_key,
        host="127.0.0.1",
        port=0,
    ) as upstream:
        controller = KillSwitchController(
            ca_cert=pki.ca_cert,
            flag_provider=fp,
            audit_logger=audit,
            upstream_target=f"localhost:{upstream.port}",
        )
        gateway = TlsGatewayClient(controller, "127.0.0.1", upstream.port)

        # Stage 1: Healthy TLS 1.3 steady state
        r1 = gateway.send_request()
        assert r1.ok is True
        assert r1.protocol == "TLSv1.3"
        assert r1.pfs_verified is True
        assert controller.state == KillSwitchState.TLS13_ENFORCED

        # Stage 2: Upstream breaks TLS 1.3 -> 3 failures auto-trip circuit breaker
        upstream.set_mode(UpstreamMode.TLS13_BROKEN)
        f1 = gateway.send_request()
        f2 = gateway.send_request()
        f3 = gateway.send_request()
        assert f1.ok is False and f1.auto_tripped is False
        assert f2.ok is False and f2.auto_tripped is False
        assert f3.ok is False and f3.auto_tripped is True
        assert controller.state == KillSwitchState.FALLBACK_TLS12_PFS

        # Stage 3: Traffic resumes safely over TLS 1.2 (PFS) without process restart
        r3 = gateway.send_request()
        assert r3.ok is True
        assert r3.protocol == "TLSv1.2"
        assert r3.cipher_name.startswith("ECDHE-")
        assert r3.pfs_verified is True

        # Stage 4: Isolated TLS 1.3 canary fails while live traffic remains on TLS 1.2 PFS
        p_fail = controller.run_canary_probe(host="127.0.0.1", port=upstream.port)
        assert p_fail.ok is False
        assert p_fail.consecutive_passes == 0
        assert controller.state == KillSwitchState.FALLBACK_TLS12_PFS
        with pytest.raises(RuntimeError, match="Cannot reintroduce TLS 1.3"):
            controller.reintroduce_tls13(actor="test-ops", reason="premature")

        # Still able to serve TLS 1.2 PFS immediately after failed canary probe
        r4 = gateway.send_request()
        assert r4.ok is True
        assert r4.protocol == "TLSv1.2"

        # Stage 5: Remediate upstream & pass 3/3 isolated TLS 1.3 canary probes
        upstream.set_mode(UpstreamMode.TLS13_HEALTHY)
        for expected_pass in (1, 2, 3):
            p_ok = controller.run_canary_probe(host="127.0.0.1", port=upstream.port)
            assert p_ok.ok is True
            assert p_ok.protocol == "TLSv1.3"
            assert p_ok.consecutive_passes == expected_pass

        # Stage 6: Promote back to TLS 1.3 & verify live traffic + hash-chained audit
        controller.reintroduce_tls13(actor="test-ops", reason="patched", ticket_id="CHG-1")
        assert controller.state == KillSwitchState.TLS13_ENFORCED
        r6 = gateway.send_request()
        assert r6.ok is True
        assert r6.protocol == "TLSv1.3"
        assert r6.pfs_verified is True

        ver = audit.verify()
        assert ver.valid is True
        assert ver.total_events >= 12


def test_external_flag_file_hot_reload_trips_killswitch(tmp_path: Path) -> None:
    pki = ensure_ephemeral_pki(tmp_path / "certs", key_algorithm="rsa-4096")
    flags_path = tmp_path / "flags.json"
    audit_path = tmp_path / "audit.jsonl"

    fp = FileBackedKillSwitchProvider(flags_path)
    audit = HashChainedAuditLogger(audit_path)

    with SimulatedUpstreamService(
        cert_file=pki.server_cert,
        key_file=pki.server_key,
        host="127.0.0.1",
        port=0,
    ) as upstream:
        controller = KillSwitchController(
            ca_cert=pki.ca_cert,
            flag_provider=fp,
            audit_logger=audit,
            upstream_target=f"localhost:{upstream.port}",
        )
        gateway = TlsGatewayClient(controller, "127.0.0.1", upstream.port)

        assert gateway.send_request().protocol == "TLSv1.3"

        # Simulate out-of-band GitOps/operator edit to flags.json
        doc = json.loads(flags_path.read_text(encoding="utf-8"))
        doc["flags"]["tls-1-3-kill-switch"]["enabled"] = True
        doc["flags"]["tls-1-3-kill-switch"]["defaultVariant"] = "fallback"
        doc["metadata"]["reason"] = "Emergency flag flip"
        doc["metadata"]["updated_by"] = "gitops-bot"
        flags_path.write_text(json.dumps(doc), encoding="utf-8")
        # Ensure mtime_ns advances even on fast filesystems
        now = time.time() + 1.0
        os.utime(flags_path, (now, now))

        resp = gateway.send_request()
        assert resp.ok is True
        assert resp.protocol == "TLSv1.2"
        assert resp.cipher_name.startswith("ECDHE-")
        assert resp.pfs_verified is True
        assert controller.state == KillSwitchState.FALLBACK_TLS12_PFS
        assert audit.verify().valid is True
