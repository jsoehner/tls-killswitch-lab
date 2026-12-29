"""Kill-switch state machine, circuit breaker, isolated TLS 1.3 canary prober, and metrics."""

from __future__ import annotations

import json
import socket
import ssl
import threading
import time
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Optional

from .audit_log import HashChainedAuditLogger
from .flag_provider import FileBackedKillSwitchProvider
from .tls_policy import (
    TLS12_PFS_AEAD_CIPHERS,
    ConnectionTelemetry,
    DynamicSslContextManager,
    SecurityPolicyViolation,
    TlsProfile,
    build_client_context,
    inspect_ssl_socket,
    validate_transport_policy,
)


class KillSwitchState(str, Enum):
    """Finite state machine states for runtime TLS transport control."""

    TLS13_ENFORCED = "TLS13_ENFORCED"
    FALLBACK_TLS12_PFS = "FALLBACK_TLS12_PFS"
    CANARY_PROBING_TLS13 = "CANARY_PROBING_TLS13"


@dataclass(frozen=True)
class CanaryProbeResult:
    """Result of an isolated TLS 1.3 canary health probe."""

    ok: bool
    protocol: str
    cipher: str
    pfs_verified: bool
    latency_ms: float
    consecutive_passes: int
    required_passes: int
    ready_to_reintroduce: bool
    error: str = ""


class KillSwitchController:
    """Coordinates OpenFeature flags, SSLContext hot-swaps, circuit breaker, canary probes, and audit logs."""

    def __init__(
        self,
        *,
        ca_cert: Path,
        flag_provider: FileBackedKillSwitchProvider,
        audit_logger: HashChainedAuditLogger,
        upstream_target: str = "localhost:19443",
    ) -> None:
        self._lock = threading.RLock()
        self.flag_provider = flag_provider
        self.audit_logger = audit_logger
        self.upstream_target = upstream_target

        initial_kill_enabled = self.flag_provider.get_kill_switch_enabled()
        initial_profile = (
            TlsProfile.TLS_1_2_PFS_FALLBACK if initial_kill_enabled else TlsProfile.TLS_1_3_STRICT
        )
        self.state = (
            KillSwitchState.FALLBACK_TLS12_PFS if initial_kill_enabled else KillSwitchState.TLS13_ENFORCED
        )
        self.ssl_manager = DynamicSslContextManager(initial_profile, ca_cert)

        self.consecutive_failures = 0
        self.consecutive_canary_passes = 0
        self.last_telemetry: Optional[ConnectionTelemetry] = None
        self.last_error = ""
        self.trips_total = 0
        self.reintroductions_total = 0
        self.canary_probes_total = 0
        self.canary_failures_total = 0
        self.requests_ok_total = 0
        self.requests_failed_total = 0
        self.policy_blocks_total = 0
        self.last_trigger_source = "startup"
        self.last_reason = "Kill switch installed and initialized."
        self.last_ticket_id = ""
        self.last_state_change_epoch = time.time()

        self.audit_logger.record(
            event_type="KILLSWITCH_INSTALLED",
            actor="runtime-bootstrap",
            reason=(
                f"Installed TLS 1.3 kill switch (provider={self.flag_provider.provider_backend}, "
                f"initial_profile={initial_profile.value})."
            ),
            previous_state="INIT",
            new_state=self.state.value,
            upstream_target=self.upstream_target,
            metadata={
                "provider_backend": self.flag_provider.provider_backend,
                "auto_trip_threshold": self.flag_provider.get_auto_trip_threshold(),
                "canary_required_passes": self.flag_provider.get_canary_required_passes(),
                "flags_path": str(self.flag_provider.flags_path),
            },
        )

    def sync_from_flags(self) -> Optional[str]:
        """Detect out-of-band edits to flags.json and apply hot-swap immediately."""
        flag_enabled = self.flag_provider.get_kill_switch_enabled()
        with self._lock:
            if flag_enabled and self.state == KillSwitchState.TLS13_ENFORCED:
                meta = self.flag_provider.get_policy_metadata()
                self._apply_trip(
                    reason=str(meta.get("reason") or "Kill switch enabled via external flag update."),
                    actor=str(meta.get("updated_by") or "flag-provider"),
                    ticket_id=str(meta.get("ticket_id") or ""),
                    event_type="KILLSWITCH_TRIPPED_FLAG_FILE",
                    trigger_source="flag_file",
                    persist_flag=False,
                )
                return "tripped_from_flag"
            if not flag_enabled and self.state == KillSwitchState.FALLBACK_TLS12_PFS:
                # Reintroduction via external flag edit still respects canary safety log visibility
                meta = self.flag_provider.get_policy_metadata()
                prev = self.state.value
                self.ssl_manager.swap_profile(TlsProfile.TLS_1_3_STRICT)
                self.state = KillSwitchState.TLS13_ENFORCED
                self.consecutive_failures = 0
                self.consecutive_canary_passes = 0
                self.reintroductions_total += 1
                self.last_trigger_source = "flag_file"
                self.last_reason = str(meta.get("reason") or "TLS 1.3 restored via external flag update.")
                self.last_ticket_id = str(meta.get("ticket_id") or "")
                self.last_state_change_epoch = time.time()
                self.audit_logger.record(
                    event_type="TLS13_REINTRODUCED_FLAG_FILE",
                    actor=str(meta.get("updated_by") or "flag-provider"),
                    reason=self.last_reason,
                    ticket_id=self.last_ticket_id,
                    previous_state=prev,
                    new_state=self.state.value,
                    upstream_target=self.upstream_target,
                )
                return "restored_from_flag"
        return None

    def _apply_trip(
        self,
        *,
        reason: str,
        actor: str,
        ticket_id: str,
        event_type: str,
        trigger_source: str,
        persist_flag: bool,
    ) -> dict[str, Any]:
        prev_state = self.state.value
        prev_profile, generation = self.ssl_manager.swap_profile(TlsProfile.TLS_1_2_PFS_FALLBACK)
        self.state = KillSwitchState.FALLBACK_TLS12_PFS
        self.consecutive_canary_passes = 0
        self.trips_total += 1
        self.last_trigger_source = trigger_source
        self.last_reason = reason
        self.last_ticket_id = ticket_id
        self.last_state_change_epoch = time.time()

        if persist_flag:
            self.flag_provider.write_kill_switch_state(
                enabled=True,
                reason=reason,
                actor=actor,
                ticket_id=ticket_id,
            )

        event = self.audit_logger.record(
            event_type=event_type,
            actor=actor,
            reason=reason,
            ticket_id=ticket_id,
            previous_state=prev_state,
            new_state=self.state.value,
            upstream_target=self.upstream_target,
            metadata={
                "previous_profile": prev_profile.value,
                "new_profile": TlsProfile.TLS_1_2_PFS_FALLBACK.value,
                "ssl_context_generation": generation,
                "trigger_source": trigger_source,
            },
        )
        return {
            "state": self.state.value,
            "profile": TlsProfile.TLS_1_2_PFS_FALLBACK.value,
            "generation": generation,
            "event_seq": event.seq,
            "event_hash": event.event_hash,
        }

    def trip(
        self,
        *,
        reason: str,
        actor: str = "operator",
        ticket_id: str = "",
        trigger_source: str = "manual",
    ) -> dict[str, Any]:
        """Manually or programmatically engage the TLS 1.3 kill switch -> TLS 1.2 (PFS)."""
        with self._lock:
            event_type = (
                "KILLSWITCH_TRIPPED_AUTO" if trigger_source == "auto_circuit_breaker" else "KILLSWITCH_TRIPPED_MANUAL"
            )
            return self._apply_trip(
                reason=reason,
                actor=actor,
                ticket_id=ticket_id,
                event_type=event_type,
                trigger_source=trigger_source,
                persist_flag=True,
            )

    def record_handshake_success(self, telemetry: ConnectionTelemetry, target: str) -> None:
        with self._lock:
            self.consecutive_failures = 0
            self.last_telemetry = telemetry
            self.last_error = ""
            self.requests_ok_total += 1
            self.audit_logger.record(
                event_type="TRAFFIC_OK",
                actor="gateway-runtime",
                reason=f"Verified TLS request over {telemetry.protocol} ({telemetry.cipher_name}).",
                previous_state=self.state.value,
                new_state=self.state.value,
                negotiated_protocol=telemetry.protocol,
                cipher_suite=telemetry.cipher_name,
                cipher_bits=telemetry.cipher_bits,
                pfs_verified=telemetry.pfs_verified,
                upstream_target=target,
            )

    def record_handshake_failure(self, exc: BaseException, target: str) -> bool:
        """Record a transport failure; returns True if the circuit breaker auto-tripped."""
        with self._lock:
            self.requests_failed_total += 1
            self.last_error = str(exc)
            threshold = self.flag_provider.get_auto_trip_threshold()

            if self.state == KillSwitchState.TLS13_ENFORCED:
                self.consecutive_failures += 1
                self.audit_logger.record(
                    event_type="TLS13_HANDSHAKE_FAILURE",
                    actor="gateway-runtime",
                    reason=f"TLS 1.3 handshake failed ({self.consecutive_failures}/{threshold}): {exc}",
                    previous_state=self.state.value,
                    new_state=self.state.value,
                    upstream_target=target,
                    metadata={
                        "consecutive_failures": self.consecutive_failures,
                        "threshold": threshold,
                        "error_type": type(exc).__name__,
                    },
                )
                if self.consecutive_failures >= threshold:
                    self._apply_trip(
                        reason=(
                            f"Auto-tripped after {self.consecutive_failures} consecutive TLS 1.3 "
                            f"failures (threshold={threshold}). Last error: {exc}"
                        ),
                        actor="circuit-breaker",
                        ticket_id="",
                        event_type="KILLSWITCH_TRIPPED_AUTO",
                        trigger_source="auto_circuit_breaker",
                        persist_flag=True,
                    )
                    return True
            else:
                self.audit_logger.record(
                    event_type="FALLBACK_REQUEST_FAILURE",
                    actor="gateway-runtime",
                    reason=f"Request failed while in {self.state.value}: {exc}",
                    previous_state=self.state.value,
                    new_state=self.state.value,
                    upstream_target=target,
                    metadata={"error_type": type(exc).__name__},
                )
            return False

    def run_canary_probe(
        self,
        *,
        host: str,
        port: int,
        server_hostname: str = "localhost",
        timeout: float = 3.0,
    ) -> CanaryProbeResult:
        """Send an isolated TLS 1.3 strict probe without mutating the live fallback SSLContext."""
        target = f"{server_hostname}:{port}"
        required = self.flag_provider.get_canary_required_passes()
        with self._lock:
            prev_state = self.state
            if prev_state == KillSwitchState.FALLBACK_TLS12_PFS:
                self.state = KillSwitchState.CANARY_PROBING_TLS13
            self.canary_probes_total += 1

        # Isolated context: NEVER alters self.ssl_manager!
        canary_ctx = build_client_context(TlsProfile.TLS_1_3_STRICT, self.ssl_manager.ca_cert)
        start = time.perf_counter()
        ok = False
        protocol = ""
        cipher = ""
        bits = 0
        pfs_verified = False
        error_msg = ""

        try:
            with socket.create_connection((host, port), timeout=timeout) as raw_sock:
                with canary_ctx.wrap_socket(raw_sock, server_hostname=server_hostname) as tls_sock:
                    telemetry = inspect_ssl_socket(tls_sock)
                    protocol = telemetry.protocol
                    cipher = telemetry.cipher_name
                    bits = telemetry.cipher_bits
                    pfs_verified = telemetry.pfs_verified

                    request = (
                        f"GET /health HTTP/1.1\r\n"
                        f"Host: {server_hostname}\r\n"
                        f"Connection: close\r\n\r\n"
                    ).encode("ascii")
                    tls_sock.sendall(request)
                    response = tls_sock.recv(4096).decode("utf-8", errors="replace")
                    if "200 OK" not in response or protocol != "TLSv1.3" or not pfs_verified:
                        raise RuntimeError(
                            f"Canary validation failed (protocol={protocol}, pfs={pfs_verified})."
                        )
                    ok = True
        except (ssl.SSLError, OSError, RuntimeError) as exc:
            error_msg = str(exc)

        latency_ms = round((time.perf_counter() - start) * 1000.0, 2)

        with self._lock:
            # Return to FALLBACK_TLS12_PFS until explicit reintroduce_tls13() promotes traffic
            if self.state == KillSwitchState.CANARY_PROBING_TLS13:
                self.state = KillSwitchState.FALLBACK_TLS12_PFS

            if ok:
                self.consecutive_canary_passes += 1
                event_type = "CANARY_PROBE_SUCCESS"
                reason = (
                    f"Isolated TLS 1.3 canary probe passed ({self.consecutive_canary_passes}/{required}) "
                    f"using {cipher} in {latency_ms} ms."
                )
            else:
                self.consecutive_canary_passes = 0
                self.canary_failures_total += 1
                event_type = "CANARY_PROBE_FAILED"
                reason = f"Isolated TLS 1.3 canary probe failed (reset to 0/{required}): {error_msg}"

            self.audit_logger.record(
                event_type=event_type,
                actor="canary-prober",
                reason=reason,
                previous_state=KillSwitchState.CANARY_PROBING_TLS13.value if prev_state == KillSwitchState.FALLBACK_TLS12_PFS else prev_state.value,
                new_state=self.state.value,
                negotiated_protocol=protocol,
                cipher_suite=cipher,
                cipher_bits=bits,
                pfs_verified=pfs_verified if ok else None,
                upstream_target=target,
                metadata={
                    "consecutive_passes": self.consecutive_canary_passes,
                    "required_passes": required,
                    "latency_ms": latency_ms,
                },
            )

            return CanaryProbeResult(
                ok=ok,
                protocol=protocol,
                cipher=cipher,
                pfs_verified=pfs_verified,
                latency_ms=latency_ms,
                consecutive_passes=self.consecutive_canary_passes,
                required_passes=required,
                ready_to_reintroduce=self.consecutive_canary_passes >= required,
                error=error_msg,
            )

    def reintroduce_tls13(
        self,
        *,
        actor: str = "operator",
        reason: str = "Upstream dependency remediated and verified via TLS 1.3 canary probes.",
        ticket_id: str = "",
        force: bool = False,
    ) -> dict[str, Any]:
        """Promote live traffic back to TLS 1.3 strict once canary threshold is satisfied."""
        required = self.flag_provider.get_canary_required_passes()
        with self._lock:
            if not force and self.consecutive_canary_passes < required:
                self.policy_blocks_total += 1
                msg = (
                    f"Cannot reintroduce TLS 1.3 yet: only {self.consecutive_canary_passes}/{required} "
                    f"consecutive isolated TLS 1.3 canary probes have passed."
                )
                self.audit_logger.record(
                    event_type="POLICY_VIOLATION_BLOCKED",
                    actor=actor,
                    reason=msg,
                    ticket_id=ticket_id,
                    previous_state=self.state.value,
                    new_state=self.state.value,
                    upstream_target=self.upstream_target,
                    metadata={
                        "consecutive_passes": self.consecutive_canary_passes,
                        "required_passes": required,
                    },
                )
                raise RuntimeError(msg)

            prev_state = self.state.value
            prev_profile, generation = self.ssl_manager.swap_profile(TlsProfile.TLS_1_3_STRICT)
            self.state = KillSwitchState.TLS13_ENFORCED
            self.consecutive_failures = 0
            self.consecutive_canary_passes = 0
            self.last_error = ""
            self.reintroductions_total += 1
            self.last_trigger_source = "manual_force" if force else "canary_verified"
            self.last_reason = reason
            self.last_ticket_id = ticket_id
            self.last_state_change_epoch = time.time()

            self.flag_provider.write_kill_switch_state(
                enabled=False,
                reason=reason,
                actor=actor,
                ticket_id=ticket_id,
            )

            event = self.audit_logger.record(
                event_type="TLS13_REINTRODUCED",
                actor=actor,
                reason=reason,
                ticket_id=ticket_id,
                previous_state=prev_state,
                new_state=self.state.value,
                upstream_target=self.upstream_target,
                metadata={
                    "previous_profile": prev_profile.value,
                    "new_profile": TlsProfile.TLS_1_3_STRICT.value,
                    "ssl_context_generation": generation,
                    "forced": force,
                },
            )
            return {
                "state": self.state.value,
                "profile": TlsProfile.TLS_1_3_STRICT.value,
                "generation": generation,
                "event_seq": event.seq,
                "event_hash": event.event_hash,
            }

    def test_policy_guardrail(self, scenario: str, *, actor: str = "operator") -> dict[str, Any]:
        """Exercise real transport-policy downgrade guardrails and record the blocked attempt."""
        scenarios: dict[str, tuple[ssl.TLSVersion, ssl.TLSVersion, str]] = {
            "tls10": (ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_2, TLS12_PFS_AEAD_CIPHERS),
            "tls11": (ssl.TLSVersion.TLSv1_1, ssl.TLSVersion.TLSv1_2, TLS12_PFS_AEAD_CIPHERS),
            "static_rsa": (
                ssl.TLSVersion.TLSv1_2,
                ssl.TLSVersion.TLSv1_2,
                "AES256-GCM-SHA384:RSA-AES256-GCM-SHA384",
            ),
            "cbc_sha1": (
                ssl.TLSVersion.TLSv1_2,
                ssl.TLSVersion.TLSv1_2,
                "ECDHE-RSA-AES256-CBC-SHA384:ECDHE-RSA-AES128-SHA",
            ),
            "rc4_export": (
                ssl.TLSVersion.TLSv1_2,
                ssl.TLSVersion.TLSv1_2,
                "ECDHE-ECDSA-RC4-SHA",
            ),
        }
        if scenario not in scenarios:
            valid = ", ".join(sorted(scenarios))
            raise ValueError(f"Unknown guardrail scenario '{scenario}'. Valid scenarios: {valid}.")

        params = scenarios[scenario]
        try:
            validate_transport_policy(*params)
        except SecurityPolicyViolation as exc:
            with self._lock:
                self.policy_blocks_total += 1
                self.audit_logger.record(
                    event_type="POLICY_VIOLATION_BLOCKED",
                    actor=actor,
                    reason=f"Guardrail test '{scenario}' blocked: {exc}",
                    previous_state=self.state.value,
                    new_state=self.state.value,
                    upstream_target=self.upstream_target,
                    metadata={"scenario": scenario, "guardrail_test": True},
                )
                return {
                    "blocked": True,
                    "scenario": scenario,
                    "reason": str(exc),
                    "policy_blocks_total": self.policy_blocks_total,
                }
        return {
            "blocked": False,
            "scenario": scenario,
            "reason": "Scenario unexpectedly passed transport policy validation.",
            "policy_blocks_total": self.policy_blocks_total,
        }

    def reset_session(
        self,
        *,
        actor: str = "operator",
        reason: str = "Interactive demo session reset to TLS 1.3 baseline.",
    ) -> dict[str, Any]:
        """Reset live controller state back to TLS 1.3 strict while preserving the audit hash chain."""
        with self._lock:
            prev_state = self.state.value
            if self.ssl_manager.get_profile() != TlsProfile.TLS_1_3_STRICT:
                self.ssl_manager.swap_profile(TlsProfile.TLS_1_3_STRICT)
            self.state = KillSwitchState.TLS13_ENFORCED
            self.consecutive_failures = 0
            self.consecutive_canary_passes = 0
            self.last_telemetry = None
            self.last_error = ""
            self.last_trigger_source = "session_reset"
            self.last_reason = reason
            self.last_ticket_id = ""
            self.last_state_change_epoch = time.time()

            self.flag_provider.write_kill_switch_state(
                enabled=False,
                reason=reason,
                actor=actor,
                ticket_id="",
            )

            event = self.audit_logger.record(
                event_type="DEMO_SESSION_RESET",
                actor=actor,
                reason=reason,
                previous_state=prev_state,
                new_state=self.state.value,
                upstream_target=self.upstream_target,
                metadata={
                    "profile": TlsProfile.TLS_1_3_STRICT.value,
                    "ssl_context_generation": self.ssl_manager.get_metadata()["generation"],
                },
            )
            return {
                "state": self.state.value,
                "profile": TlsProfile.TLS_1_3_STRICT.value,
                "generation": self.ssl_manager.get_metadata()["generation"],
                "event_seq": event.seq,
                "event_hash": event.event_hash,
            }

    def snapshot(self) -> dict[str, Any]:
        """Return a JSON-serializable snapshot of controller state, policy, and audit health."""
        self.sync_from_flags()
        with self._lock:
            verification = self.audit_logger.verify()
            required = self.flag_provider.get_canary_required_passes()
            return {
                "state": self.state.value,
                "kill_switch_enabled": self.state != KillSwitchState.TLS13_ENFORCED,
                "ssl_policy": self.ssl_manager.get_metadata(),
                "flag_provider": self.flag_provider.get_policy_metadata(),
                "auto_trip_threshold": self.flag_provider.get_auto_trip_threshold(),
                "canary_required_passes": required,
                "consecutive_failures": self.consecutive_failures,
                "consecutive_canary_passes": self.consecutive_canary_passes,
                "ready_to_reintroduce": self.consecutive_canary_passes >= required,
                "last_telemetry": (
                    {
                        "protocol": self.last_telemetry.protocol,
                        "cipher_name": self.last_telemetry.cipher_name,
                        "cipher_bits": self.last_telemetry.cipher_bits,
                        "pfs_verified": self.last_telemetry.pfs_verified,
                        "key_exchange": self.last_telemetry.key_exchange,
                    }
                    if self.last_telemetry
                    else None
                ),
                "last_error": self.last_error,
                "last_trigger_source": self.last_trigger_source,
                "last_reason": self.last_reason,
                "last_ticket_id": self.last_ticket_id,
                "counters": {
                    "trips_total": self.trips_total,
                    "reintroductions_total": self.reintroductions_total,
                    "canary_probes_total": self.canary_probes_total,
                    "canary_failures_total": self.canary_failures_total,
                    "requests_ok_total": self.requests_ok_total,
                    "requests_failed_total": self.requests_failed_total,
                    "policy_blocks_total": self.policy_blocks_total,
                },
                "audit_chain": {
                    "log_path": str(self.audit_logger.log_path),
                    "valid": verification.valid,
                    "total_events": verification.total_events,
                    "broken_seq": verification.broken_seq,
                    "error": verification.error,
                    "head_hash": verification.head_hash,
                },
            }

    def render_prometheus_metrics(self) -> str:
        """Export Prometheus exposition format metrics for dashboards and alerting."""
        snap = self.snapshot()
        state_val = 1 if snap["state"] == KillSwitchState.TLS13_ENFORCED.value else 0
        fallback_val = 1 if snap["kill_switch_enabled"] else 0
        chain_val = 1 if snap["audit_chain"]["valid"] else 0
        c = snap["counters"]

        lines = [
            "# HELP tls_killswitch_tls13_enforced Whether TLS 1.3 strict mode is currently active (1=yes, 0=no).",
            "# TYPE tls_killswitch_tls13_enforced gauge",
            f"tls_killswitch_tls13_enforced {state_val}",
            "# HELP tls_killswitch_fallback_active Whether the kill switch has engaged TLS 1.2 PFS fallback.",
            "# TYPE tls_killswitch_fallback_active gauge",
            f"tls_killswitch_fallback_active {fallback_val}",
            "# HELP tls_killswitch_consecutive_failures Consecutive TLS 1.3 handshake failures.",
            "# TYPE tls_killswitch_consecutive_failures gauge",
            f"tls_killswitch_consecutive_failures {snap['consecutive_failures']}",
            "# HELP tls_killswitch_consecutive_canary_passes Consecutive isolated TLS 1.3 canary probe passes.",
            "# TYPE tls_killswitch_consecutive_canary_passes gauge",
            f"tls_killswitch_consecutive_canary_passes {snap['consecutive_canary_passes']}",
            "# HELP tls_killswitch_trips_total Total times the TLS 1.3 kill switch was triggered.",
            "# TYPE tls_killswitch_trips_total counter",
            f"tls_killswitch_trips_total {c['trips_total']}",
            "# HELP tls_killswitch_reintroductions_total Total times TLS 1.3 was reintroduced.",
            "# TYPE tls_killswitch_reintroductions_total counter",
            f"tls_killswitch_reintroductions_total {c['reintroductions_total']}",
            "# HELP tls_killswitch_canary_probes_total Total isolated TLS 1.3 canary probes executed.",
            "# TYPE tls_killswitch_canary_probes_total counter",
            f"tls_killswitch_canary_probes_total {c['canary_probes_total']}",
            "# HELP tls_killswitch_canary_failures_total Total failed isolated TLS 1.3 canary probes.",
            "# TYPE tls_killswitch_canary_failures_total counter",
            f"tls_killswitch_canary_failures_total {c['canary_failures_total']}",
            "# HELP tls_killswitch_requests_total Total gateway requests by outcome.",
            "# TYPE tls_killswitch_requests_total counter",
            f'tls_killswitch_requests_total{{outcome="ok"}} {c["requests_ok_total"]}',
            f'tls_killswitch_requests_total{{outcome="failed"}} {c["requests_failed_total"]}',
            "# HELP tls_killswitch_policy_blocks_total Premature TLS 1.3 reintroduction attempts blocked.",
            "# TYPE tls_killswitch_policy_blocks_total counter",
            f"tls_killswitch_policy_blocks_total {c['policy_blocks_total']}",
            "# HELP tls_killswitch_audit_chain_valid Whether the SHA-256 hash-chained audit log verifies cleanly.",
            "# TYPE tls_killswitch_audit_chain_valid gauge",
            f"tls_killswitch_audit_chain_valid {chain_val}",
        ]
        return "\n".join(lines) + "\n"
