# C4 Architecture Documentation — `tls-killswitch-lab`

This document describes the architecture of **`tls-killswitch-lab`** across all four [C4 Model](https://c4model.com/) zoom levels (**Context**, **Container**, **Component**, and **Code**), plus key runtime state and sequence diagrams.

---

## Level 1: System Context

```mermaid
C4Context
    title System Context — TLS 1.3 Kill Switch Lab

    Person(operator, "SRE / Security Operator", "Monitors TLS posture, triggers fallback, audits hash-chained logs, and restores TLS 1.3 after remediation.")
    Person(developer, "Security Learner / Engineer", "Explores zero-restart TLS 1.3 to TLS 1.2 (PFS) fallback using the CLI demo or web console.")

    System(killswitch_lab, "tls-killswitch-lab", "Demonstrates zero-restart TLS 1.3 kill-switch installation, auto/manual/flag-driven fallback to TLS 1.2 (PFS), isolated canary probing, and SHA-256 audit chaining.")

    System_Ext(flagd, "CNCF OpenFeature / flagd", "Optional external feature-flag evaluation service for Kubernetes and Docker Compose.")
    System_Ext(upstream, "Upstream TLS Dependency", "Remote API, partner endpoint, or simulated local TLS server with fault injection.")
    System_Ext(prom, "Prometheus / SIEM", "Scrapes /metrics and ingests hash-chained JSONL audit head hashes for alerting and compliance.")

    Rel(operator, killswitch_lab, "Operates via CLI / REST API / Web UI", "HTTPS / Local HTTP")
    Rel(developer, killswitch_lab, "Runs 6-stage demo & pytest suite", "CLI")
    Rel(killswitch_lab, flagd, "Evaluates tls-1-3-kill-switch flag", "OpenFeature API / gRPC / File Watch")
    Rel(killswitch_lab, upstream, "Sends live traffic & isolated TLS 1.3 canary probes", "TLS 1.3 / TLS 1.2 (ECDHE+AEAD)")
    Rel(prom, killswitch_lab, "Scrapes runtime metrics & audit validity", "HTTP GET /metrics")
```

---

## Level 2: Container Diagram

```mermaid
flowchart LR
    subgraph User["Operators & Engineers"]
        OP["SRE / Learner Browser or CLI"]
    end

    subgraph Host["tls-killswitch-lab Runtime"]
        UI["Interactive Web Console\n(control_server.py + static/)"]
        CLI["tlsctl CLI Runner\n(cli.py / run_demo.sh)"]
        CORE["Kill Switch & Gateway Runtime\n(killswitch.py + gateway.py)"]
        UP["Simulated TLS Upstream\n(upstream_service.py)"]
        FLAGS[("Policy Flag Store\nconfig/flags.json")]
        AUDIT[("Hash-Chained Audit Log\nlogs/tls_killswitch_audit.jsonl")]
    end

    subgraph Optional["Optional Sidecar (docker-compose.yml)"]
        FLAGD["CNCF flagd Service\n(config/flagd.json)"]
    end

    OP -->|"HTTP :8080 (CSP/HSTS)"| UI
    OP -->|"tlsctl demo / serve / trip / restore"| CLI
    UI --> CORE
    CLI --> CORE
    UI -->|"Fault Injection Mode"| UP
    CORE -->|"Hot-Reload Read / Atomic Write"| FLAGS
    CORE -->|"Append-Only SHA-256 Chain"| AUDIT
    CORE -->|"Live TLS 1.3 or TLS 1.2 PFS :19443"| UP
    FLAGD -.->|"Optional OpenFeature Flag Source"| CORE
```

---

## Level 3: Component Diagram

```mermaid
flowchart TB
    subgraph Control["Control & Policy Plane"]
        FP["FileBackedKillSwitchProvider\n(flag_provider.py)"]
        FSM["KillSwitchController\n(killswitch.py)"]
        AUDIT["HashChainedAuditLogger\n(audit_log.py)"]
        METRICS["Prometheus Exposition\n(/metrics)"]
    end

    subgraph Data["Data Plane (TLS Transport)"]
        MGR["DynamicSslContextManager\n(tls_policy.py)"]
        GUARD["validate_transport_policy()\nDowngrade Guardrail"]
        GW["TlsGatewayClient\n(gateway.py)"]
        CANARY["Isolated TLS 1.3 Canary Prober\n(run_canary_probe)"]
    end

    subgraph Support["Local PKI & Fault Harness"]
        PKI["Ephemeral PKI Generator\n(certs.py — ECDSA P-384 / RSA-4096)"]
        UPS["SimulatedUpstreamService\n(upstream_service.py)"]
    end

    FP -->|"Boolean & Threshold Flags"| FSM
    FSM -->|"Atomic Pointer Swap"| MGR
    GUARD -->|"Enforces >= TLS 1.2 PFS+AEAD"| MGR
    FSM -->|"Records Events"| AUDIT
    FSM --> METRICS
    GW -->|"Gets Current SSLContext"| MGR
    GW -->|"Reports Handshake OK / Error"| FSM
    GW -->|"TCP + TLS Request"| UPS
    CANARY -->|"Builds Disposable TLS 1.3 Context"| UPS
    CANARY -->|"Pass / Fail Count"| FSM
    PKI -->|"ca.crt / server.crt / server.key"| MGR
    PKI --> UPS
```

---

## Level 4: Code Module Map

| Module | Key Symbols | Responsibility |
| :--- | :--- | :--- |
| [`src/tls_killswitch/certs.py`](../../src/tls_killswitch/certs.py) | `PkiBundle`, `ensure_ephemeral_pki()` | Generates ephemeral Root CA and `localhost` leaf cert (ECDSA P-384 primary, RSA-4096 fallback). Discards CA private key immediately after signing. |
| [`src/tls_killswitch/tls_policy.py`](../../src/tls_killswitch/tls_policy.py) | `TlsProfile`, `TLS12_PFS_AEAD_CIPHERS`, `SecurityPolicyViolation`, `validate_transport_policy()`, `build_client_context()`, `DynamicSslContextManager`, `inspect_ssl_socket()` | Defines hardened TLS 1.3 strict and TLS 1.2 PFS-only AEAD profiles, blocks legacy downgrade, and performs thread-safe zero-restart `SSLContext` swaps. |
| [`src/tls_killswitch/audit_log.py`](../../src/tls_killswitch/audit_log.py) | `AuditEvent`, `AuditVerificationResult`, `HashChainedAuditLogger` | Appends canonical JSONL events linked by SHA-256 (`prev_hash` -> `event_hash`), resumes chain on restart, and detects tampering or deletions. |
| [`src/tls_killswitch/flag_provider.py`](../../src/tls_killswitch/flag_provider.py) | `FileBackedKillSwitchProvider`, `_OpenFeatureFileAdapter`, `get_raw_document()` | Hot-reloads `config/flags.json` via `st_mtime_ns`, exposes raw JSON policy snapshots for the UI, and binds to CNCF `openfeature-sdk` when installed (stdlib fallback otherwise). |
| [`src/tls_killswitch/killswitch.py`](../../src/tls_killswitch/killswitch.py) | `KillSwitchState`, `CanaryProbeResult`, `KillSwitchController`, `test_policy_guardrail()`, `reset_session()` | Implements the FSM, circuit-breaker auto-trip, isolated TLS 1.3 canary probes, premature-restore blocking, live downgrade guardrail testing, chain-preserving session reset, and Prometheus `/metrics` rendering. |
| [`src/tls_killswitch/upstream_service.py`](../../src/tls_killswitch/upstream_service.py) | `UpstreamMode`, `SimulatedUpstreamService` | Multi-threaded TLS server switching instantaneously between `tls13_healthy` and `tls13_broken` (TLS 1.2 PFS only). |
| [`src/tls_killswitch/gateway.py`](../../src/tls_killswitch/gateway.py) | `GatewayResponse`, `TlsGatewayClient` | Executes real TLS + HTTP/1.1 requests using the active `SSLContext` and feeds telemetry/errors back to `KillSwitchController`. |
| [`src/tls_killswitch/control_server.py`](../../src/tls_killswitch/control_server.py) | `ControlPlaneServer`, `SECURITY_HEADERS`, `_status_payload()` | Serves the zero-inline-JS/CSS interactive console, unified REST API (`/api/v1/*` including `POST /api/v1/policy/test-guardrail` and `POST /api/v1/demo/reset`), `/metrics`, strict CSP headers, and optional Bearer token auth. |
| [`src/tls_killswitch/cli.py`](../../src/tls_killswitch/cli.py) | `run_demo()`, `run_serve()`, `main()` | Provides `tlsctl` subcommands (`demo`, `serve --ephemeral --open`, `status`, `trip`, `restore`, `audit verify`, `audit tail`). |

---

## State Machine & End-to-End Sequence

### Kill-Switch Finite State Machine

```mermaid
stateDiagram-v2
    [*] --> TLS13_ENFORCED : Bootstrap (KILLSWITCH_INSTALLED)
    TLS13_ENFORCED --> FALLBACK_TLS12_PFS : 3x TLS 1.3 failures (Auto-Trip)
    TLS13_ENFORCED --> FALLBACK_TLS12_PFS : Manual API / CLI / flags.json = true
    FALLBACK_TLS12_PFS --> CANARY_PROBING_TLS13 : Run isolated TLS 1.3 probe
    CANARY_PROBING_TLS13 --> FALLBACK_TLS12_PFS : Probe failed (reset 0/3)
    CANARY_PROBING_TLS13 --> FALLBACK_TLS12_PFS : Probe passed (increment N/3)
    FALLBACK_TLS12_PFS --> TLS13_ENFORCED : 3/3 Canary passes + Restore
```

### Failure, Fallback, Canary Probe & Recovery Sequence

```mermaid
sequenceDiagram
    autonumber
    participant GW as TlsGatewayClient
    participant KS as KillSwitchController
    participant UP as Upstream TLS Service
    participant AU as HashChainedAuditLogger

    GW->>UP: HTTPS GET /api/data (TLS 1.3 Strict)
    UP-->>GW: 200 OK (TLSv1.3 / TLS_AES_256_GCM_SHA384)
    GW->>KS: record_handshake_success()
    KS->>AU: Append TRAFFIC_OK (SHA-256 linked)

    Note over UP: Upstream regresses to tls13_broken (TLS 1.2 only)

    loop Attempts 1..3
        GW->>UP: TLS 1.3 ClientHello
        UP--xGW: TLSV1_ALERT_PROTOCOL_VERSION
        GW->>KS: record_handshake_failure()
        KS->>AU: Append TLS13_HANDSHAKE_FAILURE
    end

    KS->>KS: Auto-Trip -> Atomic swap to TLS_1_2_PFS_FALLBACK
    KS->>AU: Append KILLSWITCH_TRIPPED_AUTO

    GW->>UP: HTTPS GET /api/data (TLSv1.2 max=1.2, ECDHE+AEAD)
    UP-->>GW: 200 OK (TLSv1.2 / ECDHE-ECDSA-AES256-GCM-SHA384)
    GW->>AU: Append TRAFFIC_OK (PFS=True)

    Note over UP: Upstream patched back to tls13_healthy

    loop Isolated Canary Probes 1..3
        KS->>UP: Disposable TLS 1.3 Context GET /health
        UP-->>KS: 200 OK (TLSv1.3)
        KS->>AU: Append CANARY_PROBE_SUCCESS (n/3)
    end

    KS->>KS: Promote -> Atomic swap to TLS_1_3_STRICT
    KS->>AU: Append TLS13_REINTRODUCED
```

---

## Interactive Browser Console & Guardrail Verification Flow

```mermaid
flowchart LR
    Browser["Interactive Console (Zero-Inline CSP)"] <-->|"HTTP :8080 (Optional Bearer Auth)"| ControlPlane["control_server.py (:8080)"]
    ControlPlane -->|"POST /api/v1/request"| Gateway["TlsGatewayClient (Live Traffic)"]
    ControlPlane -->|"POST /api/v1/killswitch/* (trip / probe / restore)"| FSM["KillSwitchController"]
    ControlPlane -->|"POST /api/v1/policy/test-guardrail"| Policy["validate_transport_policy()"]
    ControlPlane -->|"POST /api/v1/demo/reset"| Reset["DEMO_SESSION_RESET (Chain Intact)"]
    ControlPlane -->|"GET /api/v1/status, /api/v1/audit, /metrics"| Obs["Unified _status_payload() & Forensics"]
    Gateway --> FSM
    Policy -->|"POLICY_VIOLATION_BLOCKED"| Audit["HashChainedAuditLogger (SHA-256)"]
    Reset --> Audit
    FSM --> Audit
    Obs -->|"flags_document"| Flags["OpenFeature flags.json"]
    Obs --> Audit
```

### Hardened Control-Plane Request & Auth Flow (ADR-0008)

```mermaid
sequenceDiagram
    autonumber
    participant B as "Operator Browser"
    participant CP as "control_server.py (:8080)"
    participant KS as "KillSwitchController"
    participant AU as "HashChainedAuditLogger (SHA-256)"

    Note over CP: Startup guard — non-loopback bind without a token
    CP->>CP: "_is_external_bind(host) and no admin_token?"
    alt "TLS_KILLSWITCH_REQUIRE_ADMIN_TOKEN=1"
        CP-->>B: "RuntimeError — refuses to start"
    else "Warning-only mode"
        CP->>CP: "Emit loud stderr warning (visible in container logs)"
    end

    B->>CP: "GET /api/v1/audit (no Authorization header)"
    alt "admin_token configured"
        CP-->>B: "401 Unauthorized (audit trail protected)"
    else "No token configured (local demo)"
        CP-->>B: "200 Audit events JSON"
    end

    B->>CP: "POST /api/v1/killswitch/trip + Bearer token"
    CP->>CP: "hmac.compare_digest constant-time check"
    CP->>KS: "trip(reason, actor, ticket_id)"
    KS->>AU: "Append KILLSWITCH_TRIPPED_MANUAL (hash chain)"
    KS-->>CP: "{state, profile, generation, event_hash}"
    CP-->>B: "200 Result + status snapshot"

    Note over CP: Gateway reads capped at 1 MiB (MAX_RESPONSE_BYTES)
    B->>CP: "POST /api/v1/request"
    CP-->>B: "200 Gateway response (bounded)"
```

### Presenter-Paced Guided Tour Overlay Lifecycle

```mermaid
stateDiagram-v2
    [*] --> Idle
    Idle --> AutoPlaying : Click "Auto-Play 6-Stage Tour"
    Idle --> ManualGuide : Click Stage Pill / Manual Action (Overlays ON)
    ManualGuide --> Idle : Dismiss / Esc
    AutoPlaying --> Paused : Click Pause or Press Space
    Paused --> AutoPlaying : Click Resume or Press Space
    AutoPlaying --> AutoPlaying : Countdown Complete / Click Next (ArrowRight)
    Paused --> AutoPlaying : Click Next (ArrowRight)
    AutoPlaying --> ManualStep : Select "Manual · Click Next" Pace
    ManualStep --> AutoPlaying : Click Next / Switch Timed Pace
    AutoPlaying --> Completed : Stage 6 Audit Verified VALID
    AutoPlaying --> Idle : Stop Tour / Close / Esc
    Completed --> Idle : Finish & Explore / Reset Session
```
