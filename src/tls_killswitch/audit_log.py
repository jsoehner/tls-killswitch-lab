"""Tamper-evident SHA-256 hash-chained JSONL audit logger for TLS kill-switch events."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import sys
import threading
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Optional

GENESIS_HASH = "0" * 64


@dataclass(frozen=True)
class AuditEvent:
    """Single immutable audit record linked to the previous event via SHA-256."""

    seq: int
    timestamp_utc: str
    event_type: str
    actor: str
    reason: str
    ticket_id: str
    previous_state: str
    new_state: str
    negotiated_protocol: str
    cipher_suite: str
    cipher_bits: int
    pfs_verified: Optional[bool]
    upstream_target: str
    metadata: dict[str, Any] = field(default_factory=dict)
    prev_hash: str = GENESIS_HASH
    event_hash: str = ""


@dataclass(frozen=True)
class AuditVerificationResult:
    """Outcome of verifying a hash-chained JSONL audit log."""

    valid: bool
    total_events: int
    broken_seq: Optional[int] = None
    error: Optional[str] = None
    head_hash: str = GENESIS_HASH


def _canonical_event_hash(payload: dict[str, Any]) -> str:
    hashable = {k: v for k, v in payload.items() if k != "event_hash"}
    canonical = json.dumps(hashable, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


class HashChainedAuditLogger:
    """Thread-safe append-only JSONL logger with cryptographic hash chaining."""

    def __init__(self, log_path: Path) -> None:
        self._lock = threading.Lock()
        self.log_path = Path(log_path)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._seq = 0
        self._prev_hash = GENESIS_HASH
        self._resume_from_existing()

    def _resume_from_existing(self) -> None:
        if not self.log_path.is_file() or self.log_path.stat().st_size == 0:
            return
        last_line = ""
        with self.log_path.open("r", encoding="utf-8") as handle:
            for line in handle:
                stripped = line.strip()
                if stripped:
                    last_line = stripped
        if last_line:
            try:
                record = json.loads(last_line)
                self._seq = int(record.get("seq", 0))
                self._prev_hash = str(record.get("event_hash", GENESIS_HASH))
            except (json.JSONDecodeError, TypeError, ValueError):
                # A corrupted tail must not crash startup. Resume from genesis so
                # the next recorded event breaks the chain visibly, and verify()
                # will report the tampering instead of failing with a raw traceback.
                print(
                    f"WARNING: audit log '{self.log_path}' has a corrupted final line; "
                    "resuming from genesis. Run 'tlsctl audit verify' — the chain will "
                    "be reported as TAMPERED until the log is restored.",
                    file=sys.stderr,
                )

    def record(
        self,
        *,
        event_type: str,
        actor: str,
        reason: str,
        previous_state: str,
        new_state: str,
        ticket_id: str = "",
        negotiated_protocol: str = "",
        cipher_suite: str = "",
        cipher_bits: int = 0,
        pfs_verified: Optional[bool] = None,
        upstream_target: str = "",
        metadata: Optional[dict[str, Any]] = None,
    ) -> AuditEvent:
        """Append a signed SHA-256 hash-chained record and flush to disk."""
        with self._lock:
            next_seq = self._seq + 1
            timestamp = dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z")
            draft = AuditEvent(
                seq=next_seq,
                timestamp_utc=timestamp,
                event_type=event_type,
                actor=actor,
                reason=reason,
                ticket_id=ticket_id,
                previous_state=previous_state,
                new_state=new_state,
                negotiated_protocol=negotiated_protocol,
                cipher_suite=cipher_suite,
                cipher_bits=int(cipher_bits),
                pfs_verified=pfs_verified,
                upstream_target=upstream_target,
                metadata=metadata or {},
                prev_hash=self._prev_hash,
                event_hash="",
            )
            payload = asdict(draft)
            event_hash = _canonical_event_hash(payload)
            payload["event_hash"] = event_hash

            encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n"
            with self.log_path.open("a", encoding="utf-8") as handle:
                handle.write(encoded)
                handle.flush()

            self._seq = next_seq
            self._prev_hash = event_hash
            return AuditEvent(**payload)

    def tail(self, limit: int = 50) -> list[dict[str, Any]]:
        """Return the most recent `limit` events in chronological order."""
        if not self.log_path.is_file():
            return []
        with self._lock:
            lines = [line.strip() for line in self.log_path.read_text(encoding="utf-8").splitlines() if line.strip()]
        selected = lines[-limit:] if limit > 0 else lines
        return [json.loads(line) for line in selected]

    def verify(self) -> AuditVerificationResult:
        """Verify the integrity of the current audit log file."""
        return self.verify_chain(self.log_path)

    @classmethod
    def verify_chain(cls, log_path: Path) -> AuditVerificationResult:
        """Independently verify sequence continuity and SHA-256 hash links for a JSONL file."""
        path = Path(log_path)
        if not path.is_file():
            return AuditVerificationResult(valid=True, total_events=0, head_hash=GENESIS_HASH)

        expected_prev = GENESIS_HASH
        expected_seq = 1
        total = 0

        try:
            with path.open("r", encoding="utf-8") as handle:
                for line_no, raw_line in enumerate(handle, start=1):
                    line = raw_line.strip()
                    if not line:
                        continue
                    record = json.loads(line)
                    total += 1
                    seq = record.get("seq")
                    if seq != expected_seq:
                        return AuditVerificationResult(
                            valid=False,
                            total_events=total,
                            broken_seq=seq if isinstance(seq, int) else line_no,
                            error=f"Sequence mismatch at line {line_no}: expected {expected_seq}, got {seq}.",
                            head_hash=expected_prev,
                        )
                    if record.get("prev_hash") != expected_prev:
                        return AuditVerificationResult(
                            valid=False,
                            total_events=total,
                            broken_seq=seq,
                            error=f"Hash chain break at seq {seq}: prev_hash does not match prior event_hash.",
                            head_hash=expected_prev,
                        )
                    computed = _canonical_event_hash(record)
                    stored = record.get("event_hash")
                    if computed != stored:
                        return AuditVerificationResult(
                            valid=False,
                            total_events=total,
                            broken_seq=seq,
                            error=f"Tampering detected at seq {seq}: recomputed SHA-256 does not match stored event_hash.",
                            head_hash=expected_prev,
                        )
                    expected_prev = stored
                    expected_seq += 1
        except (json.JSONDecodeError, OSError) as exc:
            return AuditVerificationResult(
                valid=False,
                total_events=total,
                broken_seq=expected_seq,
                error=f"Audit log parse failure: {exc}",
                head_hash=expected_prev,
            )

        return AuditVerificationResult(valid=True, total_events=total, head_hash=expected_prev)
