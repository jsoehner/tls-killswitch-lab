# tls-killswitch-lab — Runtime TLS 1.3 Kill Switch & TLS 1.2 (PFS) Fallback

An educational, real-wire reference lab demonstrating how to **install, trigger, monitor, and cryptographically audit** a zero-restart **TLS 1.3 kill switch** that safely falls back to **TLS 1.2 with strict Perfect Forward Secrecy (ECDHE + AEAD only)**, probes remediated upstreams with **isolated TLS 1.3 canary checks**, and reintroduces **TLS 1.3** once healthy.

![TLS 1.3 Kill Switch Architecture](docs/images/tls-killswitch-architecture.png)

---

## Why This Project Exists

Rolling out strict TLS 1.3 occasionally hits real-world regressions: ossified middleboxes, legacy vendor load balancers, HSM firmware bugs, or broken partner proxies. Without a pre-installed kill switch, teams face a bad choice:

- Leave the outage running while waiting for a full container rebuild and restart, **or**
- Perform an ad-hoc rollback that accidentally re-enables **TLS 1.0/1.1**, **Static RSA (`kRSA`)**, or **CBC/SHA-1**.

`tls-killswitch-lab` solves both problems on real TCP/OpenSSL sockets with zero restarts, hard downgrade guardrails, isolated canary recovery, and tamper-evident SHA-256 audit logs.

---

## Key Capabilities

| Capability | Implementation | Why It Matters |
| :--- | :--- | :--- |
| **Atomic Zero-Restart Hot-Swap** | `DynamicSslContextManager` (`tls_policy.py`) | Swaps `ssl.SSLContext` references under an `RLock`; in-flight sockets drain cleanly. |
| **Hard TLS 1.2 (PFS) Floor** | Explicit 6-suite `ECDHE` + AEAD allowlist, `min=1.2, max=1.2` | Prevents `kRSA`, CBC, RC4, 3DES, SHA-1, and TLS 1.0/1.1—and avoids the OpenSSL `!RSA` footgun. |
| **3 Trigger Paths** | Circuit breaker (3x errors), Manual CLI/API, `config/flags.json` hot-reload | Supports automated failover, incident-response overrides, and GitOps control. |
| **CNCF OpenFeature Ready** | `FileBackedKillSwitchProvider` + `config/flagd.json` | Uses `openfeature-sdk` when installed; seamless stdlib fallback otherwise. |
| **Isolated TLS 1.3 Canary Probes** | Disposable `TLS_1_3_STRICT` context (`3/3` consecutive pass gate) | Verifies upstream remediation *without* exposing live TLS 1.2 traffic to flapping. |
| **Tamper-Evident Audit Log** | SHA-256 hash-chained JSONL (`audit_log.py`) | Detects edits, insertions, or deletions for SOC 2 / PCI-DSS / incident forensics. |
| **Interactive Console & Metrics** | Stdlib HTTP dashboard (`:8080`) + Prometheus `/metrics` | Strict CSP, HSTS, `nosniff`, `DENY` headers; `TLS_KILLSWITCH_ADMIN_TOKEN` protects mutating endpoints **and** the audit trail; external binds without a token are refused or loudly warned. |

---

## Quickstart

### 0. Watch the No-Setup Demo Video (58s, 720p H.264 MP4)

No runtime needed — watch all 6 stages execute with real OpenSSL handshakes, colorful **Problem / Solution / Live Wire Evidence** overlay dialogs, policy guardrail blocks, 3/3 isolated canary probes, and SHA-256 audit chain verification:

[![Watch the TLS 1.3 Kill Switch Demo Video](docs/images/tls-guided-tour-overlay.png)](docs/videos/tls-killswitch-demo.mp4)

> **[Play or download `docs/videos/tls-killswitch-demo.mp4` (2.2 MB, 1280x720 H.264)](docs/videos/tls-killswitch-demo.mp4)** — Re-record anytime with `python3 scripts/record_demo_video.py`.

Prefer a guided listen? The **narrated version** (`docs/videos/tls-killswitch-demo-narrated.mp4`, 3:52, 5.8 MB) speaks every overlay dialog aloud and adds bouncing **arrow pointers + spotlight highlights** marking the console section each dialog explains — see [docs/videos/NARRATION.md](docs/videos/NARRATION.md) and [ADR-0009](docs/adr/0009-narrated-demo-video-pipeline-and-presenter-pointer-overlays.md).

### 1. Run the 6-Stage Real-Wire Demo (with GHCR & SLSA Pre-Flight)

```bash
# Displays GHCR run & verify steps, runs a live SLSA attestation check when
# `gh` is authenticated, then executes the 6-stage real-wire TLS demo
./run_demo.sh

# Launch the interactive browser console with clean ephemeral state (auto-opens browser)
./run_demo.sh --browser

# Strictly pull from ghcr.io, verify SLSA provenance & uid=65532, then run
./run_demo.sh --verify-ghcr

# Verify and execute the 6-stage demo directly inside the signed GHCR container
./run_demo.sh --run-container

# Serve the interactive browser console from the signed --read-only GHCR container
./run_demo.sh --browser --run-container
```

Executes an ephemeral ECDSA P-384 Root CA + real multi-threaded local OpenSSL server through all 6 stages:
1. Healthy `TLSv1.3` (`TLS_AES_256_GCM_SHA384`, `PFS=True`)
2. Upstream regression (`tls13_broken`) → 3x real `TLSV1_ALERT_PROTOCOL_VERSION` errors → **auto-trip**
3. Safe fallback traffic on `TLSv1.2` (`ECDHE-ECDSA-AES256-GCM-SHA384`, `PFS=True`) — **zero restart**
4. Isolated TLS 1.3 canary probe fails; premature `reintroduce_tls13()` **blocked by policy**
5. Upstream remediated (`tls13_healthy`) → **3/3 isolated TLS 1.3 canary probes pass**
6. Promoted back to `TLSv1.3`; **SHA-256 audit hash chain verified `VALID`**

Pass `--json` for structured machine-readable output or `--key-algorithm rsa-4096` to test the RSA-4096 fallback PKI profile.

### 2. Launch the Interactive Browser Console

![Interactive Browser Console Overview](docs/images/tls-interactive-browser-console.png)

```bash
# Quickest clean-state browser demo (auto-opens http://127.0.0.1:8080)
./run_demo.sh --browser

# Or invoke the CLI directly (add --ephemeral for isolated temp state, --open to auto-open)
PYTHONPATH=src python3 -m tls_killswitch.cli serve --port 8080 --upstream-port 19443 --ephemeral --open
```

Open `http://127.0.0.1:8080` to explore the CSP-strict interactive console featuring:
- **6-Stage Guided Walkthrough & Presenter-Paced Overlay Dialogs** — colorful floating boxes (emerald/crimson/amber/sky/violet) with spotlight highlights, **The Problem / The Solution / Live Wire Evidence** callouts, selectable reading pace (`8s`, `6s`, `3.5s`, or `Manual`), `Pause`/`Resume`/`Next`, keyboard shortcuts, and **Reset Session**
- **Live SVG Architecture & Wire-Flow Diagram** updating in real time as contexts hot-swap
- **Live Traffic Generator (1 req/s)** and chronological **Wire Handshake Stream**
- **Policy Downgrade Guardrail Tester** (TLS 1.0, TLS 1.1, Static RSA, CBC/SHA-1, RC4, premature restore)
- **Tabbed Forensics Panel** (filterable **SHA-256 Hash-Chained Audit Log** with row inspector, live **OpenFeature `flags.json`**, and **Prometheus `/metrics`**)
- Optional in-memory **Bearer Token** unlock bar when `TLS_KILLSWITCH_ADMIN_TOKEN` is enabled (protects mutating `POST /api/v1/*` endpoints and `GET /api/v1/audit`)

![Guided Tour Overlay Dialogs](docs/images/tls-guided-tour-overlay.png)

### 3. Run from GitHub Container Registry (`ghcr.io`)

Every push to `main` automatically bumps the SemVer tag (`vX.Y.Z` via `scripts/next_semver.py`), builds a **0-CVE Chainguard Wolfi distroless** multi-arch image (`linux/amd64` & `linux/arm64`, `uid=65532`, no shell, no `pip`), attests SLSA build provenance, and publishes to `ghcr.io`.

```bash
# Pull the latest signed multi-arch image (or pin an immutable version like :1.0.0)
docker pull ghcr.io/jsoehner/tls-killswitch-lab:latest

# Run the 6-stage real-wire demo under a --read-only root filesystem (uid=65532)
docker run --rm --read-only --tmpfs /tmp ghcr.io/jsoehner/tls-killswitch-lab:latest -m tls_killswitch.cli demo

# Launch the interactive educational dashboard on http://127.0.0.1:8080
docker run --rm -p 8080:8080 ghcr.io/jsoehner/tls-killswitch-lab:latest

# Or start with the CNCF flagd OpenFeature sidecar (read_only: true)
# NOTE: docker compose binds the control plane to 0.0.0.0, so it refuses to
# start without a token by default. Set one first:
export TLS_KILLSWITCH_ADMIN_TOKEN="$(openssl rand -hex 32)"
docker compose up
```

> **Security note:** When the control plane binds any non-loopback address, the server
> warns on stderr if `TLS_KILLSWITCH_ADMIN_TOKEN` is unset. Set
> `TLS_KILLSWITCH_REQUIRE_ADMIN_TOKEN=1` to turn that warning into a hard startup
> failure (the default in `docker-compose.yml`).

### 4. Operate via `tlsctl` CLI

```bash
# Inspect live policy & audit chain integrity
PYTHONPATH=src python3 -m tls_killswitch.cli status

# Engage fallback via hot-reloaded flag file (no restart)
PYTHONPATH=src python3 -m tls_killswitch.cli trip --reason "Vendor TLS 1.3 middlebox issue" --ticket-id INC-1042

# Verify SHA-256 hash-chained audit log
PYTHONPATH=src python3 -m tls_killswitch.cli audit verify

# Clear flag to reintroduce TLS 1.3 after upstream remediation
PYTHONPATH=src python3 -m tls_killswitch.cli restore --reason "Vendor patched and canary verified" --ticket-id CHG-2048
```

### 5. Run the Automated Test Suite

```bash
PYTHONPATH=src pytest -v
```

*(If your Fedora host ships Python 3.15 with user packages under 3.14, run `PYTHONPATH="src:$HOME/.local/lib/python3.14/site-packages" python3 -m pytest -v`.)*

---

## Kill-Switch State Machine

```mermaid
stateDiagram-v2
    [*] --> TLS13_ENFORCED : Install Kill Switch
    TLS13_ENFORCED --> FALLBACK_TLS12_PFS : 3x TLS 1.3 Errors (Auto-Trip)
    TLS13_ENFORCED --> FALLBACK_TLS12_PFS : Manual CLI / API / Flag Flip
    FALLBACK_TLS12_PFS --> CANARY_PROBING_TLS13 : Isolated TLS 1.3 Probe
    CANARY_PROBING_TLS13 --> FALLBACK_TLS12_PFS : Fail (Reset 0/3)
    CANARY_PROBING_TLS13 --> FALLBACK_TLS12_PFS : Pass (Count N/3)
    FALLBACK_TLS12_PFS --> TLS13_ENFORCED : 3/3 Passes + Restore
```

---

## Documentation & Visual Guides

- **[Educational Guide](docs/EDUCATION_GUIDE.md)** — Why TLS 1.3 rollouts fail, common downgrade footguns (`!RSA`, uncapped `max_version`), visual posture comparisons, and hash-chain forensics.
- **[C4 Architecture](docs/architecture/C4-ARCHITECTURE.md)** — Context, Container, Component, and Code-level diagrams with full sequence and state flows.
- **[Production Patterns](docs/PRODUCTION_PATTERNS.md)** — Blueprints for **CNCF OpenFeature + `flagd`**, **Envoy xDS**, **NGINX**, **HAProxy**, and Prometheus alerting rules.
- **[Frequently Asked Questions (FAQ)](docs/FAQ.md)** — Downgrade attacks vs. policy fallback, PQC readiness, OpenFeature wiring, and troubleshooting.
- **[Contributing Guide](CONTRIBUTING.md)** — Development, testing, and commit conventions.

---

## Architecture Decisions (ADRs)

- **[ADR-0009: Narrated Demo Video Pipeline & Presenter Pointer Overlays](docs/adr/0009-narrated-demo-video-pipeline-and-presenter-pointer-overlays.md)** — Speaks every overlay dialog aloud via cached edge-tts clips, drives narration-paced recording with drift-free muxing, and adds bouncing arrow pointers + spotlight highlights tying each dialog to its console section.
- **[ADR-0008: Control-Plane Auth Enforcement, Bounded Resource Consumption & PKI Bundle Integrity](docs/adr/0008-control-plane-auth-enforcement-and-runtime-hardening.md)** — Refuses or loudly warns on unauthenticated external binds, protects the audit trail with the Bearer gate, caps gateway response reads at 1 MiB, and verifies PKI bundle integrity before reuse.
- **[ADR-0007: CSP-Strict Interactive Browser Console & Ephemeral Demo Mode](docs/adr/0007-csp-strict-interactive-browser-console-and-ephemeral-demo-mode.md)** — Delivers a zero-dependency, strict-CSP browser walkthrough (`./run_demo.sh --browser`), ephemeral demo state, live guardrail tester, and chain-preserving reset.
- **[ADR-0006: Zero-CVE Chainguard Distroless Base & Auto SemVer Tagging](docs/adr/0006-zero-cve-chainguard-distroless-and-auto-semver-tagging.md)** — Cuts image CVEs from `216 → 0` using digest-pinned Chainguard distroless (`uid=65532`, `--read-only`) and bumps `vX.Y.Z` image tags on every push.

To browse all 9 architectural decisions and validation rules, visit [docs/adr/README.md](docs/adr/README.md).

---

## License

Licensed under the [MIT License](LICENSE).
