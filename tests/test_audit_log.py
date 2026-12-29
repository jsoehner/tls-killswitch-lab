"""Unit tests for SHA-256 hash-chained tamper-evident JSONL audit logging."""

from __future__ import annotations

import json
from pathlib import Path

from tls_killswitch.audit_log import GENESIS_HASH, HashChainedAuditLogger


def test_hash_chain_links_and_resumes_across_restarts(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    logger = HashChainedAuditLogger(log_path)
    e1 = logger.record(
        event_type="KILLSWITCH_INSTALLED",
        actor="bootstrap",
        reason="init",
        previous_state="INIT",
        new_state="TLS13_ENFORCED",
    )
    e2 = logger.record(
        event_type="TRAFFIC_OK",
        actor="gateway",
        reason="ok",
        previous_state="TLS13_ENFORCED",
        new_state="TLS13_ENFORCED",
        negotiated_protocol="TLSv1.3",
        cipher_suite="TLS_AES_256_GCM_SHA384",
        pfs_verified=True,
    )
    assert e1.prev_hash == GENESIS_HASH
    assert e2.prev_hash == e1.event_hash

    # Re-open logger to simulate process restart
    reloaded = HashChainedAuditLogger(log_path)
    e3 = reloaded.record(
        event_type="KILLSWITCH_TRIPPED_MANUAL",
        actor="ops",
        reason="incident",
        previous_state="TLS13_ENFORCED",
        new_state="FALLBACK_TLS12_PFS",
    )
    assert e3.seq == 3
    assert e3.prev_hash == e2.event_hash

    ver = HashChainedAuditLogger.verify_chain(log_path)
    assert ver.valid is True
    assert ver.total_events == 3
    assert ver.head_hash == e3.event_hash


def test_detects_field_tampering(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    logger = HashChainedAuditLogger(log_path)
    logger.record(
        event_type="KILLSWITCH_INSTALLED",
        actor="bootstrap",
        reason="init",
        previous_state="INIT",
        new_state="TLS13_ENFORCED",
    )
    logger.record(
        event_type="KILLSWITCH_TRIPPED_MANUAL",
        actor="ops",
        reason="approved change",
        previous_state="TLS13_ENFORCED",
        new_state="FALLBACK_TLS12_PFS",
    )

    lines = log_path.read_text(encoding="utf-8").splitlines()
    tampered = json.loads(lines[1])
    tampered["reason"] = "unapproved tampered reason"
    lines[1] = json.dumps(tampered, sort_keys=True)
    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    ver = HashChainedAuditLogger.verify_chain(log_path)
    assert ver.valid is False
    assert ver.broken_seq == 2
    assert "Tampering detected" in (ver.error or "")


def test_detects_deleted_record(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    logger = HashChainedAuditLogger(log_path)
    for i in range(3):
        logger.record(
            event_type="TRAFFIC_OK",
            actor="gateway",
            reason=f"req-{i}",
            previous_state="TLS13_ENFORCED",
            new_state="TLS13_ENFORCED",
        )

    lines = log_path.read_text(encoding="utf-8").splitlines()
    del lines[1]
    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    ver = HashChainedAuditLogger.verify_chain(log_path)
    assert ver.valid is False
    assert ver.error is not None
