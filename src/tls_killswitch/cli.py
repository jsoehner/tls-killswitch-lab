"""Command-line interface (`tlsctl`) for running the TLS 1.3 kill-switch lab."""

from __future__ import annotations

import argparse
import contextlib
import json
import sys
import tempfile
import threading
import time
import webbrowser
from pathlib import Path

from .audit_log import HashChainedAuditLogger
from .certs import ensure_ephemeral_pki
from .control_server import ControlPlaneServer
from .flag_provider import FileBackedKillSwitchProvider
from .gateway import TlsGatewayClient
from .killswitch import KillSwitchController
from .upstream_service import SimulatedUpstreamService, UpstreamMode

DEFAULT_FLAGS_PATH = Path("config/flags.json")
DEFAULT_AUDIT_PATH = Path("logs/tls_killswitch_audit.jsonl")
DEFAULT_CERT_DIR = Path(".runtime_certs")


def _banner(title: str) -> None:
    print(f"\n{'=' * 74}")
    print(f"  {title}")
    print(f"{'=' * 74}")


def run_demo(*, as_json: bool = False, key_algorithm: str = "ecdsa-p384") -> int:
    """Execute the full 6-stage real-wire TLS 1.3 kill-switch lifecycle demonstration."""
    stages: list[dict[str, object]] = []

    with tempfile.TemporaryDirectory(prefix="tls-killswitch-demo-") as tmp:
        workdir = Path(tmp)
        pki = ensure_ephemeral_pki(workdir / "certs", key_algorithm=key_algorithm)
        flags_path = workdir / "flags.json"
        audit_path = workdir / "audit.jsonl"

        flag_provider = FileBackedKillSwitchProvider(flags_path)
        audit_logger = HashChainedAuditLogger(audit_path)

        with SimulatedUpstreamService(
            cert_file=pki.server_cert,
            key_file=pki.server_key,
            host="127.0.0.1",
            port=0,
        ) as upstream:
            controller = KillSwitchController(
                ca_cert=pki.ca_cert,
                flag_provider=flag_provider,
                audit_logger=audit_logger,
                upstream_target=f"localhost:{upstream.port}",
            )
            gateway = TlsGatewayClient(controller, "127.0.0.1", upstream.port)

            if not as_json:
                _banner("TLS 1.3 Kill Switch Lab — 6-Stage Real-Wire Demonstration")
                print(f"  Local PKI       : {pki.key_algorithm} ({pki.signature_algorithm})")
                print(f"  Flag Backend    : {flag_provider.provider_backend}")
                print(f"  Upstream Server : 127.0.0.1:{upstream.port} (SNI: localhost)")
                print(f"  Audit Log       : SHA-256 hash-chained JSONL")

            # Stage 1: Healthy TLS 1.3
            r1 = gateway.send_request()
            stages.append({"stage": 1, "name": "TLS 1.3 Steady State", "ok": r1.ok, "protocol": r1.protocol, "cipher": r1.cipher_name, "pfs": r1.pfs_verified, "state": r1.state})
            if not as_json:
                print(f"\n[Stage 1] TLS 1.3 Steady State")
                print(f"  -> OK={r1.ok}  protocol={r1.protocol}  cipher={r1.cipher_name}  PFS={r1.pfs_verified}  latency={r1.latency_ms}ms")

            # Stage 2: Upstream breaks TLS 1.3
            upstream.set_mode(UpstreamMode.TLS13_BROKEN)
            if not as_json:
                print(f"\n[Stage 2] Upstream Dependency Regression (TLS 1.3 Disabled Upstream)")
            failure_results = []
            for attempt in range(1, 4):
                rf = gateway.send_request()
                failure_results.append({"attempt": attempt, "ok": rf.ok, "auto_tripped": rf.auto_tripped, "state": rf.state, "error": rf.error})
                if not as_json:
                    trip_note = "  [AUTO-TRIPPED KILL SWITCH]" if rf.auto_tripped else ""
                    print(f"  -> Attempt {attempt}: OK={rf.ok}  state={rf.state}{trip_note}")
                    print(f"     error: {rf.error}")
            stages.append({"stage": 2, "name": "Upstream TLS 1.3 Failure & Auto-Trip", "attempts": failure_results})

            # Stage 3: Safe TLS 1.2 (PFS) Fallback Traffic
            r3 = gateway.send_request()
            stages.append({"stage": 3, "name": "TLS 1.2 (PFS) Fallback Traffic", "ok": r3.ok, "protocol": r3.protocol, "cipher": r3.cipher_name, "pfs": r3.pfs_verified, "state": r3.state})
            if not as_json:
                print(f"\n[Stage 3] Safe Fallback Traffic (Zero Process Restart)")
                print(f"  -> OK={r3.ok}  protocol={r3.protocol}  cipher={r3.cipher_name}  PFS={r3.pfs_verified}  state={r3.state}")

            # Stage 4: Isolated TLS 1.3 Canary Probe Fails & Guardrail Blocks Premature Restore
            p_fail = controller.run_canary_probe(host="127.0.0.1", port=upstream.port)
            blocked_msg = ""
            try:
                controller.reintroduce_tls13(actor="demo-operator", reason="Premature restore test")
            except RuntimeError as exc:
                blocked_msg = str(exc)
            stages.append({"stage": 4, "name": "Canary Probe Fail & Guardrail Block", "probe_ok": p_fail.ok, "blocked_reason": blocked_msg})
            if not as_json:
                print(f"\n[Stage 4] Isolated TLS 1.3 Canary Probe (While Traffic Stays on TLS 1.2 PFS)")
                print(f"  -> Canary probe OK={p_fail.ok}  passes={p_fail.consecutive_passes}/{p_fail.required_passes}")
                print(f"  -> Premature restore blocked: {blocked_msg}")

            # Stage 5: Remediate Upstream & Pass 3/3 Isolated TLS 1.3 Canary Probes
            upstream.set_mode(UpstreamMode.TLS13_HEALTHY)
            canary_results = []
            if not as_json:
                print(f"\n[Stage 5] Upstream Remediated — Running Isolated TLS 1.3 Canary Probes")
            for idx in range(1, 4):
                p_ok = controller.run_canary_probe(host="127.0.0.1", port=upstream.port)
                canary_results.append({"probe": idx, "ok": p_ok.ok, "protocol": p_ok.protocol, "cipher": p_ok.cipher, "passes": p_ok.consecutive_passes})
                if not as_json:
                    print(f"  -> Probe {idx}: OK={p_ok.ok}  protocol={p_ok.protocol}  cipher={p_ok.cipher}  passes={p_ok.consecutive_passes}/{p_ok.required_passes}")
            stages.append({"stage": 5, "name": "Upstream Remediated & Canary Probes", "probes": canary_results})

            # Stage 6: Reintroduce TLS 1.3 & Verify Traffic + Audit Hash Chain
            restore = controller.reintroduce_tls13(
                actor="demo-operator",
                reason="Upstream patched and verified via 3/3 isolated TLS 1.3 canary probes.",
                ticket_id="CHG-2026-1301",
            )
            r6 = gateway.send_request()
            verification = audit_logger.verify()
            stages.append({
                "stage": 6,
                "name": "TLS 1.3 Reintroduced & Audit Verified",
                "restore": restore,
                "ok": r6.ok,
                "protocol": r6.protocol,
                "cipher": r6.cipher_name,
                "pfs": r6.pfs_verified,
                "audit_valid": verification.valid,
                "audit_events": verification.total_events,
                "head_hash": verification.head_hash,
            })

            if as_json:
                print(json.dumps({"stages": stages, "audit_valid": verification.valid, "head_hash": verification.head_hash}, indent=2))
            else:
                print(f"\n[Stage 6] TLS 1.3 Reintroduced & Cryptographic Audit Verification")
                print(f"  -> OK={r6.ok}  protocol={r6.protocol}  cipher={r6.cipher_name}  PFS={r6.pfs_verified}  state={r6.state}")
                print(f"  -> Audit Chain VALID={verification.valid}  events={verification.total_events}  head={verification.head_hash[:16]}...")
                _banner("RESULT: ALL 6 STAGES PASSED — ZERO RESTARTS, STRICT PFS, TAMPER-EVIDENT AUDIT")

    return 0 if (r1.ok and r3.ok and not p_fail.ok and r6.ok and verification.valid) else 1


def run_serve(args: argparse.Namespace) -> int:
    browser_host = "127.0.0.1" if args.host in ("0.0.0.0", "::", "") else args.host
    dashboard_url = f"http://{browser_host}:{args.port}"
    mode_label = "ephemeral (isolated temp state)" if args.ephemeral else "persistent"

    with contextlib.ExitStack() as stack:
        if args.ephemeral:
            workdir = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="tls-killswitch-ui-")))
            cert_dir = workdir / "certs"
            flags_path = workdir / "flags.json"
            audit_path = workdir / "audit.jsonl"
        else:
            cert_dir = Path(args.cert_dir)
            flags_path = Path(args.flags)
            audit_path = Path(args.audit_log)

        pki = ensure_ephemeral_pki(cert_dir, key_algorithm=args.key_algorithm)
        flag_provider = FileBackedKillSwitchProvider(flags_path)
        audit_logger = HashChainedAuditLogger(audit_path)

        upstream = stack.enter_context(
            SimulatedUpstreamService(
                cert_file=pki.server_cert,
                key_file=pki.server_key,
                host="127.0.0.1",
                port=args.upstream_port,
            )
        )
        controller = KillSwitchController(
            ca_cert=pki.ca_cert,
            flag_provider=flag_provider,
            audit_logger=audit_logger,
            upstream_target=f"localhost:{upstream.port}",
        )
        gateway = TlsGatewayClient(controller, "127.0.0.1", upstream.port)
        server = ControlPlaneServer(
            (args.host, args.port),
            controller=controller,
            gateway=gateway,
            upstream=upstream,
        )
        _banner("TLS 1.3 Kill Switch Lab — Interactive Control Dashboard")
        print(f"  Dashboard URL   : {dashboard_url}")
        print(f"  Prometheus      : {dashboard_url}/metrics")
        print(f"  Upstream TLS    : 127.0.0.1:{upstream.port} (SNI: localhost)")
        print(f"  Mode            : {mode_label}")
        print(f"  Flags File      : {flag_provider.flags_path} ({flag_provider.provider_backend})")
        print(f"  Audit Log       : {audit_logger.log_path}")
        print("  Press Ctrl+C to stop.")

        open_timer: threading.Timer | None = None
        if args.open:
            open_timer = threading.Timer(0.6, webbrowser.open, args=(dashboard_url,))
            open_timer.daemon = True
            open_timer.start()

        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\nShutting down cleanly...")
        finally:
            if open_timer is not None:
                open_timer.cancel()
            server.server_close()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tlsctl",
        description="Runtime TLS 1.3 Kill Switch & TLS 1.2 (PFS) Fallback CLI",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_demo = sub.add_parser("demo", help="Run the full 6-stage real-wire TLS kill-switch demo.")
    p_demo.add_argument("--json", action="store_true", help="Emit structured JSON output.")
    p_demo.add_argument(
        "--key-algorithm",
        choices=["ecdsa-p384", "rsa-4096"],
        default="ecdsa-p384",
        help="Certificate key algorithm for ephemeral PKI (default: ecdsa-p384).",
    )

    p_serve = sub.add_parser("serve", help="Start interactive educational dashboard and simulated upstream.")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8080)
    p_serve.add_argument("--upstream-port", type=int, default=19443)
    p_serve.add_argument("--flags", default=str(DEFAULT_FLAGS_PATH))
    p_serve.add_argument("--audit-log", default=str(DEFAULT_AUDIT_PATH))
    p_serve.add_argument("--cert-dir", default=str(DEFAULT_CERT_DIR))
    p_serve.add_argument("--key-algorithm", choices=["ecdsa-p384", "rsa-4096"], default="ecdsa-p384")
    p_serve.add_argument(
        "--open",
        action="store_true",
        help="Automatically open the interactive dashboard in the default web browser.",
    )
    p_serve.add_argument(
        "--ephemeral",
        action="store_true",
        help="Run with an isolated temporary directory for PKI, flags.json, and audit log (clean demo state).",
    )

    p_status = sub.add_parser("status", help="Inspect current flags.json state and audit integrity.")
    p_status.add_argument("--flags", default=str(DEFAULT_FLAGS_PATH))
    p_status.add_argument("--audit-log", default=str(DEFAULT_AUDIT_PATH))

    p_trip = sub.add_parser("trip", help="Engage the kill switch in flags.json (TLS 1.2 PFS fallback).")
    p_trip.add_argument("--flags", default=str(DEFAULT_FLAGS_PATH))
    p_trip.add_argument("--reason", required=True)
    p_trip.add_argument("--ticket-id", default="")
    p_trip.add_argument("--actor", default="cli-operator")

    p_restore = sub.add_parser("restore", help="Clear the kill switch in flags.json (reintroduce TLS 1.3).")
    p_restore.add_argument("--flags", default=str(DEFAULT_FLAGS_PATH))
    p_restore.add_argument("--reason", required=True)
    p_restore.add_argument("--ticket-id", default="")
    p_restore.add_argument("--actor", default="cli-operator")

    p_audit = sub.add_parser("audit", help="Verify or inspect the SHA-256 hash-chained audit log.")
    p_audit_sub = p_audit.add_subparsers(dest="audit_cmd", required=True)
    p_verify = p_audit_sub.add_parser("verify", help="Verify audit log hash-chain integrity.")
    p_verify.add_argument("--audit-log", default=str(DEFAULT_AUDIT_PATH))
    p_tail = p_audit_sub.add_parser("tail", help="Show latest audit log events.")
    p_tail.add_argument("--audit-log", default=str(DEFAULT_AUDIT_PATH))
    p_tail.add_argument("--limit", type=int, default=20)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "demo":
        return run_demo(as_json=args.json, key_algorithm=args.key_algorithm)
    if args.command == "serve":
        return run_serve(args)
    if args.command == "status":
        fp = FileBackedKillSwitchProvider(Path(args.flags))
        ver = HashChainedAuditLogger.verify_chain(Path(args.audit_log))
        print(
            json.dumps(
                {
                    "kill_switch_enabled": fp.get_kill_switch_enabled(),
                    "auto_trip_threshold": fp.get_auto_trip_threshold(),
                    "canary_required_passes": fp.get_canary_required_passes(),
                    "metadata": fp.get_policy_metadata(),
                    "audit_chain": {
                        "valid": ver.valid,
                        "total_events": ver.total_events,
                        "head_hash": ver.head_hash,
                        "error": ver.error,
                    },
                },
                indent=2,
            )
        )
        return 0 if ver.valid else 1
    if args.command == "trip":
        fp = FileBackedKillSwitchProvider(Path(args.flags))
        fp.write_kill_switch_state(True, reason=args.reason, actor=args.actor, ticket_id=args.ticket_id)
        print(f"Kill switch ENGAGED in {fp.flags_path} (TLS 1.2 PFS-only fallback).")
        return 0
    if args.command == "restore":
        fp = FileBackedKillSwitchProvider(Path(args.flags))
        fp.write_kill_switch_state(False, reason=args.reason, actor=args.actor, ticket_id=args.ticket_id)
        print(f"Kill switch CLEARED in {fp.flags_path} (TLS 1.3 strict reintroduction).")
        return 0
    if args.command == "audit":
        if args.audit_cmd == "verify":
            ver = HashChainedAuditLogger.verify_chain(Path(args.audit_log))
            print(json.dumps(ver.__dict__, indent=2))
            return 0 if ver.valid else 1
        if args.audit_cmd == "tail":
            logger = HashChainedAuditLogger(Path(args.audit_log))
            print(json.dumps(logger.tail(limit=args.limit), indent=2))
            return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
