# Architecture Decision Records (ADRs)

This directory tracks significant architectural and cryptographic security decisions for **`tls-killswitch-lab`** using lightweight Markdown ADR (MADR) format.

## Index of Architectural Decisions

| ADR | Title | Status | Summary |
| :--- | :--- | :--- | :--- |
| [ADR-0001](0001-openfeature-kill-switch-and-atomic-sslcontext-hot-swap.md) | OpenFeature Kill Switch & Atomic `SSLContext` Hot-Swap | Accepted | Decouples TLS fallback control from process restarts using CNCF OpenFeature-compatible hot-reloading flags and locked `SSLContext` pointer swaps. |
| [ADR-0002](0002-strict-tls12-pfs-fallback-floor-and-downgrade-guardrails.md) | Strict TLS 1.2 (PFS) Fallback Floor & Downgrade Guardrails | Accepted | Pins fallback to `TLSv1.2..TLSv1.2` with an explicit 6-suite `ECDHE` + AEAD allowlist and blocks TLS 1.0/1.1, Static RSA, CBC, RC4, and SHA-1. |
| [ADR-0003](0003-canary-probing-before-tls13-reintroduction.md) | Isolated Canary Probing Before TLS 1.3 Reintroduction | Accepted | Requires 3/3 consecutive isolated TLS 1.3 health probes to succeed before live traffic can be promoted back from TLS 1.2 PFS fallback. |
| [ADR-0004](0004-hash-chained-audit-logging-and-security-headers.md) | Hash-Chained Audit Logging & Defense-in-Depth Headers | Accepted | Uses append-only SHA-256 hash-chained JSONL audit records, optional bearer-token API protection, and strict HTTP security headers. |
| [ADR-0005](0005-multi-arch-ghcr-container-pipeline-and-provenance.md) | Multi-Arch Hardened Container Pipeline & GHCR Provenance | Accepted | Hardens a multi-stage non-root image, gates publishing on smoke tests and Trivy scans, and publishes signed `amd64`/`arm64` images to `ghcr.io`. |
| [ADR-0006](0006-zero-cve-chainguard-distroless-and-auto-semver-tagging.md) | Zero-CVE Chainguard Distroless Base & Auto SemVer Tagging | Accepted | Migrates from `python:3.12-slim` (216 CVEs) to digest-pinned Chainguard distroless (**0 CVEs**, `uid=65532`, `--read-only`) and bumps `vX.Y.Z` image tags on every push. |
| [ADR-0007](0007-csp-strict-interactive-browser-console-and-ephemeral-demo-mode.md) | CSP-Strict Interactive Browser Console & Ephemeral Demo Mode | Accepted | Adds a zero-dependency, CSP-strict interactive console (`./run_demo.sh --browser`), ephemeral temp state, real downgrade guardrail tester, and chain-preserving session reset. |
| [ADR-0008](0008-control-plane-auth-enforcement-and-runtime-hardening.md) | Control-Plane Auth Enforcement, Bounded Resource Consumption & PKI Bundle Integrity | Accepted | Refuses or loudly warns on unauthenticated external binds, protects the audit trail with the Bearer gate, caps gateway response reads at 1 MiB, verifies PKI bundle integrity before reuse, and degrades gracefully on malformed flags or corrupted audit tails. |
| [ADR-0009](0009-narrated-demo-video-pipeline-and-presenter-pointer-overlays.md) | Narrated Demo Video Pipeline & Presenter Pointer Overlays | Accepted | Synthesizes per-dialog edge-tts narration with cached, backoff-retried clips; drives manual-pace recording with narration-length holds and drift-free `adelay`/`amix` muxing; captures explicit frames for static holds; and adds theme-colored bouncing arrow markers that tie each overlay dialog to the console section it explains. |

## Compliance Gate

Run the automated ADR Gatekeeper locally or in CI:

```bash
python3 scripts/adr_gatekeeper.py
```
