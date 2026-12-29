# ADR-0007: CSP-Strict Interactive Browser Console & Ephemeral Demo Mode

- **Status:** Accepted
- **Date:** 2026-12-29
- **Deciders:** Jeff Soehner, Platform Security Engineering

## Context

`tls-killswitch-lab` needed a turnkey interactive browser demonstration option capable of showing real-wire OpenSSL handshakes, automatic circuit-breaker failover, policy downgrade guardrails, isolated TLS 1.3 canary probes, and SHA-256 audit hash-chain inspection.

Any browser UI introduced into this repository must preserve three existing architectural guarantees:
1. **Strict HTTP security headers & CSP (ADR-0004):** `script-src 'self'; style-src 'self'; frame-ancestors 'none'; base-uri 'self'` with zero inline scripts/styles and optional `TLS_KILLSWITCH_ADMIN_TOKEN` protection on mutating endpoints.
2. **Zero-CVE Chainguard distroless footprint (ADR-0006):** No Node.js build chain, no extra Python web frameworks, and no external CDN dependencies.
3. **Immutable `--read-only` container execution:** Interactive demos launched locally or inside GHCR containers must avoid dirtying tracked repository files such as `config/flags.json` or leaving stale audit logs behind.

## Decision

1. **Zero-dependency, CSP-strict vanilla HTML5/CSS3/ES6 console (`src/tls_killswitch/static/`):**
   - Implement the full interactive experience (6-stage guided walkthrough & presenter-paced auto-play tour, floating color-coded spotlight overlay dialog boxes with **The Problem** / **The Solution** / **Live Wire Evidence** callouts, configurable reading paces `8s` / `6s` / `3.5s` / `Manual` with Pause/Resume/Next controls and keyboard shortcuts, live SVG architecture/wire-flow diagram, 1 req/s traffic simulator, wire handshake stream, 5-scenario policy downgrade guardrail tester, filterable SHA-256 audit row inspector, OpenFeature `flags.json` viewer, Prometheus `/metrics` tab, and in-memory-only Bearer token unlock bar) using local static assets only.
   - Enforce **zero** inline `<script>` / `<style>` tags, **zero** `style=` or `on*=` HTML attributes, and **zero** `.style.` DOM mutations (all visual state transitions use CSS classes and SVG attributes). Back this invariant with an automated regression test (`test_static_assets_csp_strict_compliance`).
2. **Ephemeral demo mode & browser launchers (`cli.py`, `run_demo.sh`):**
   - Add `--ephemeral` (allocating an isolated `tempfile.TemporaryDirectory` for PKI certs, `flags.json`, and `audit.jsonl`) and `--open` to `tlsctl serve`.
   - Add `--browser` / `--ui`, `--port`, `--upstream-port`, and `--no-open` to `./run_demo.sh`, supporting both local execution and `--browser --run-container` inside the signed `--read-only --tmpfs /tmp` distroless GHCR image with a readiness-polling host browser opener.
3. **Unified control-plane status schema & interactive endpoints (`control_server.py`, `killswitch.py`, `flag_provider.py`):**
   - Standardize all `GET /api/v1/status` and `POST /api/v1/*` responses on `_status_payload()`, adding `flags_document` via `FileBackedKillSwitchProvider.get_raw_document()` alongside `upstream_mode`, `upstream_port`, and `auth_required`.
   - Add `POST /api/v1/policy/test-guardrail` (invoking the real `validate_transport_policy()` checks for `tls10`, `tls11`, `static_rsa`, `cbc_sha1`, and `rc4_export`, incrementing `policy_blocks_total` and recording `POLICY_VIOLATION_BLOCKED`).
   - Add `POST /api/v1/demo/reset` (returning upstream to `tls13_healthy` and controller to `TLS13_ENFORCED` while appending a `DEMO_SESSION_RESET` event so the SHA-256 audit chain stays continuous and `VALID`).
   - Protect both new mutating endpoints with the existing constant-time Bearer token check.
4. **Reproducible zero-setup walkthrough video (`scripts/record_demo_video.py`, `docs/videos/tls-killswitch-demo.mp4`):**
   - Provide a Playwright + headless Chrome CDP `Page.startScreencast` recorder transcoded via system `ffmpeg` (`-fps_mode cfr`, H.264 `yuv420p`, `+faststart`) so stakeholders can review the full 6-stage real-wire overlay tour without installing Python or Docker.

## Consequences

- **Positive:** Preserves 0 CVEs and zero new runtime dependencies; works completely offline and inside `--read-only` distroless containers; lets engineers visually verify real OpenSSL handshakes, downgrade blocks, and hash chains in one command (`./run_demo.sh --browser`); prevents CSP regressions automatically via `pytest`.
- **Negative:** UI state management and DOM updates are written in vanilla ES6 rather than a component framework such as React or Vue.
- **Mitigation:** Keep UI logic centralized in a compact, readable state object inside `src/tls_killswitch/static/app.js`, render untrusted values exclusively via `textContent`, and cover API + CSP invariants in `tests/test_control_server.py`.
