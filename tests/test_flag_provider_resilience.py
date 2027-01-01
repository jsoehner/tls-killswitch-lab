"""Regression tests for resilient flag evaluation and audit log recovery."""

from __future__ import annotations

import json
from pathlib import Path

from tls_killswitch.audit_log import HashChainedAuditLogger
from tls_killswitch.flag_provider import FileBackedKillSwitchProvider


def test_malformed_int_flag_falls_back_to_default(tmp_path: Path) -> None:
    flags_path = tmp_path / "flags.json"
    fp = FileBackedKillSwitchProvider(flags_path)
    assert fp.get_auto_trip_threshold() == 3

    doc = json.loads(flags_path.read_text(encoding="utf-8"))
    doc["flags"]["tls-auto-trip-threshold"] = {"value": "not-a-number"}
    flags_path.write_text(json.dumps(doc), encoding="utf-8")
    assert fp.get_auto_trip_threshold() == 3

    doc["flags"]["tls-canary-required-passes"] = {"value": None}
    flags_path.write_text(json.dumps(doc), encoding="utf-8")
    assert fp.get_canary_required_passes() == 3

    # Non-dict flag shapes must not crash either.
    doc["flags"]["tls-auto-trip-threshold"] = ["malformed"]
    flags_path.write_text(json.dumps(doc), encoding="utf-8")
    assert fp.get_auto_trip_threshold() == 3


def test_corrupted_audit_tail_does_not_crash_startup(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    logger = HashChainedAuditLogger(log_path)
    logger.record(
        event_type="TEST_EVENT",
        actor="tester",
        reason="baseline",
        previous_state="INIT",
        new_state="INIT",
    )

    # Corrupt the final line, as a tamperer might.
    lines = log_path.read_text(encoding="utf-8").splitlines()
    lines[-1] = "{not-valid-json"
    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    # Startup must not raise; it warns and resumes from genesis.
    resumed = HashChainedAuditLogger(log_path)
    assert resumed._seq == 0

    # The next event breaks the chain, which verify() must report as tampered.
    resumed.record(
        event_type="TEST_EVENT_2",
        actor="tester",
        reason="after corruption",
        previous_state="INIT",
        new_state="INIT",
    )
    result = HashChainedAuditLogger.verify_chain(log_path)
    assert result.valid is False