# Frequently Asked Questions (FAQ)

### Q1. Isn't falling back from TLS 1.3 to TLS 1.2 a downgrade attack?
No. A **downgrade attack** occurs when an *unauthorized man-in-the-middle (MITM)* tampers with handshake messages to trick two peers into negotiating a weaker protocol or cipher than both support (mitigated by RFC 8446 §4.1.3 downgrade sentinels and `TLS_FALLBACK_SCSV`).

Here, the fallback is an **explicit, authenticated, audited runtime policy decision** owned by the service operator, strictly bounded to `TLSv1.2` with **Perfect Forward Secrecy (ECDHE) and AEAD** only. TLS 1.0, TLS 1.1, SSLv3, Static RSA (`kRSA`), CBC, RC4, 3DES, and SHA-1 remain permanently blocked.

### Q2. Why cap `maximum_version = TLSv1_2` during fallback instead of just lowering `minimum_version`?
When a middlebox, WAF, or vendor load balancer actively fails on a TLS 1.3 `ClientHello`, leaving `maximum_version = TLSv1_3` means your client *continues sending TLS 1.3 ClientHellos* and keeps failing. Explicitly pinning both `minimum_version` and `maximum_version` to `TLSv1.2` guarantees clean TLS 1.2 negotiation until the upstream is patched.

### Q3. Why does `tls_policy.py` avoid `!RSA` in OpenSSL cipher strings?
In OpenSSL's cipher string grammar, `!RSA` disables **both** static RSA key exchange (`kRSA`) **and** RSA certificate authentication (`ECDHE-RSA-*`). Using an explicit 6-suite `ECDHE-*` + AEAD allowlist ensures forward secrecy for both ECDSA and RSA leaf certificates without accidentally breaking `ECDHE-RSA-*` upstreams.

### Q4. How do I trigger the kill switch without restarting the service?
There are three supported paths—all perform an atomic in-memory `SSLContext` pointer swap:
1. **Automatic circuit breaker:** After `tls-auto-trip-threshold` (default `3`) consecutive TLS 1.3 handshake failures.
2. **Manual CLI or REST API:**
   - CLI: `python3 -m tls_killswitch.cli trip --reason "Vendor outage" --ticket-id INC-42`
   - API: `POST /api/v1/killswitch/trip`
3. **Out-of-band flag-file / GitOps edit:** Set `flags["tls-1-3-kill-switch"]["enabled"] = true` in `config/flags.json` (detected automatically via `st_mtime_ns` on the next request).

### Q5. Does running a canary probe affect live traffic on TLS 1.2?
No. `KillSwitchController.run_canary_probe()` builds a completely separate, disposable `TLS_1_3_STRICT` `SSLContext` just for the `/health` probe. `DynamicSslContextManager` stays locked on `TLS_1_2_PFS_FALLBACK` until `3/3` consecutive canary probes pass and `reintroduce_tls13()` is invoked.

### Q6. Does this project work with CNCF OpenFeature?
Yes. If `openfeature-sdk` is installed, `FileBackedKillSwitchProvider` registers a real OpenFeature `AbstractProvider` and evaluates flags via `openfeature.api.get_client()`. If `openfeature-sdk` is absent (for example in a minimal Python runtime), it falls back cleanly to the identical local JSON-backed evaluation API and reports `provider_backend = "builtin-openfeature-compat"`. A drop-in `config/flagd.json` is included for running CNCF `flagd`.

### Q7. Can the same kill-switch pattern protect Post-Quantum Cryptography (PQC) rollouts?
Yes. Hybrid PQC key exchanges (`X25519MLKEM768`, `SecP384r1MLKEM1024`) send larger `ClientHello` messages that occasionally trigger packet-fragmentation or middlebox bugs, similar to early TLS 1.3 rollouts. The exact same circuit-breaker + isolated canary + hash-chained audit pattern governs safe fallback between PQC hybrid and classical `P-384` / `ECDHE` (and `ML-DSA-65` -> `RSA-4096` certificate hierarchies).

### Q8. How do I protect the control plane API in shared or lab networks?
Export `TLS_KILLSWITCH_ADMIN_TOKEN` before launching `tlsctl serve` (or pass it into `docker compose up`):
```bash
export TLS_KILLSWITCH_ADMIN_TOKEN="your-random-secret-token"
PYTHONPATH=src python3 -m tls_killswitch.cli serve
```
All mutating `POST /api/v1/*` endpoints **and** the `GET /api/v1/audit` trail immediately enforce constant-time (`hmac.compare_digest`) `Authorization: Bearer <token>` checks. No hardcoded secrets exist in the repository.

If the server binds any non-loopback address without a token, it prints a prominent stderr warning. To make that a hard startup failure instead, set `TLS_KILLSWITCH_REQUIRE_ADMIN_TOKEN=1` (already the default in `docker-compose.yml`):
```bash
export TLS_KILLSWITCH_REQUIRE_ADMIN_TOKEN=1
```

> **Note:** `GET /api/v1/status` and `/metrics` remain unauthenticated so the dashboard and Prometheus can bootstrap; they expose operational state only, never credentials or the full audit trail.

### Q9. How do I verify the audit log hasn't been tampered with?
```bash
PYTHONPATH=src python3 -m tls_killswitch.cli audit verify --audit-log logs/tls_killswitch_audit.jsonl
```
The command recomputes every SHA-256 hash link from genesis (`0000...0000`) to `head_hash` and exits non-zero if any field was modified, inserted, or deleted.

### Q10. Why did Fedora report `ModuleNotFoundError: No module named '_pytest'` when running `pytest` directly?
On systems that recently upgraded `/usr/bin/python3` from Python 3.14 to 3.15 while user packages remain under `~/.local/lib/python3.14/site-packages`, run:
```bash
PYTHONPATH="src:$HOME/.local/lib/python3.14/site-packages" python3 -m pytest -v
```
Or create an isolated virtual environment (`python3 -m venv .venv && . .venv/bin/activate && pip install -e ".[dev,openfeature]"`).

### Q11. How do I pull and verify the published `ghcr.io` container image?
Multi-arch (`linux/amd64`, `linux/arm64`) **0-CVE Chainguard Wolfi distroless** images are linted with Hadolint, Trivy-scanned (`CRITICAL,HIGH,MEDIUM` = 0 CVEs), attested with SLSA build provenance, automatically SemVer-tagged (`vX.Y.Z` → `:X.Y.Z`, `:X.Y`, `:X`, `:latest`, `:main`, `:sha-*`), and published to GitHub Container Registry on every push to `main`:
```bash
docker pull ghcr.io/jsoehner/tls-killswitch-lab:latest
gh attestation verify oci://ghcr.io/jsoehner/tls-killswitch-lab:latest --owner jsoehner
docker run --rm --read-only --tmpfs /tmp ghcr.io/jsoehner/tls-killswitch-lab:latest -m tls_killswitch.cli demo
```
The image runs as unprivileged `uid=65532` (`nonroot`) with **no shell (`/bin/sh` absent)**, **no package manager or `pip`**, root-owned immutable code/dependencies, and write access restricted solely to `/app/config`, `/app/logs`, and `/app/.runtime_certs` (`0700`).

### Q12. How do I launch the interactive browser console locally or from the signed container?
Use `./run_demo.sh --browser` for a clean ephemeral local session that automatically opens your default browser:
```bash
# Local runtime on default http://127.0.0.1:8080
./run_demo.sh --browser

# Custom port or headless/SSH session without auto-opening a browser
./run_demo.sh --browser --port 9090 --upstream-port 19543 --no-open

# Run inside the signed --read-only Chainguard distroless GHCR container
./run_demo.sh --browser --run-container

# Or call the CLI directly
PYTHONPATH=src python3 -m tls_killswitch.cli serve --port 8080 --upstream-port 19443 --ephemeral --open
```

### Q13. Why does the interactive browser console avoid external CDNs, inline scripts, and inline styles?
To uphold **ADR-0004** (`Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'`) and **ADR-0006** (0-CVE Chainguard distroless footprint):
- Zero inline `<script>` / `<style>` tags, zero `style=` / `on*=` attributes, and zero `.style.` DOM mutations (enforced automatically by `test_static_assets_csp_strict_compliance` in `tests/test_control_server.py`).
- Zero external CDNs or Node build tools, keeping the console 100% self-contained, air-gap/offline friendly, and free of third-party frontend CVEs.

### Q14. Does clicking "Reset Session" in the browser console break or truncate the SHA-256 audit log?
No. `POST /api/v1/demo/reset` **never** deletes or rewrites audit history. It switches the upstream back to `tls13_healthy`, atomically returns the active `SSLContext` to `TLS_1_3_STRICT`, resets live failure/canary counters, updates `flags.json` to `enabled=false`, and **appends a `DEMO_SESSION_RESET` event** to the existing SHA-256 chain so verification stays `VALID`. To start each run with a completely fresh PKI bundle, flag file, and audit log, launch with `--ephemeral` (the default in `./run_demo.sh --browser`).

### Q15. Can I slow down, pause, or step manually through the interactive browser demo?
Yes. Next to **Auto-Play 6-Stage Tour**, select your reading pace:
- **Slow (`8s/step`)** — generous reading time for live workshops or screen-shares
- **Presenter (`6s/step`, default)** — balanced pacing with a 6-segment countdown bar
- **Brisk (`3.5s/step`)** — quick end-to-end verification pass
- **Manual (`Click Next`)** — holds every colorful overlay dialog until you click **Next Step →**

Every stage displays a non-blocking **color-coded overlay dialog** (emerald for success, crimson for failures, amber for safe TLS 1.2 PFS fallback, sky blue for isolated canary probes, violet for blocked downgrades) with **The Problem**, **The Solution**, and **Live Wire Evidence**, plus spotlight highlighting on the corresponding dashboard section. Press `Space` to pause/resume, `→` (`ArrowRight`) to advance, or `Esc` to close/stop the tour. Toggle **Overlays: ON/OFF** anytime in the header, or click any step pill in the 6-stage stepper to open its guide dialog.

### Q16. Can I watch or share the demo without installing Python or Docker?
Yes. Open or share the pre-recorded 58.5-second 720p H.264 video at [`docs/videos/tls-killswitch-demo.mp4`](videos/tls-killswitch-demo.mp4) (`2.20 MB`, `1280×720`, `yuv420p`, `+faststart`). It plays in GitHub, browsers, Slack, Teams, and slide decks without running any code. To regenerate it locally after UI changes:
```bash
PYTHONPATH=src python3 scripts/record_demo_video.py --pace-ms 6000
```

### Q17. What stops an attacker on the network from remotely tripping or resetting my kill switch?
Three layers, per [ADR-0008](adr/0008-control-plane-auth-enforcement-and-runtime-hardening.md):
1. **Bearer token enforcement:** `TLS_KILLSWITCH_ADMIN_TOKEN` protects every mutating `POST /api/v1/*` endpoint **and** `GET /api/v1/audit` with constant-time (`hmac.compare_digest`) validation.
2. **External-bind guard:** if the server binds any non-loopback address without a token, it prints a loud stderr warning; `TLS_KILLSWITCH_REQUIRE_ADMIN_TOKEN=1` turns that into a hard startup failure (the default in `docker-compose.yml`).
3. **Least exposure:** the optional `flagd` sidecar binds its gRPC port to `127.0.0.1` only.

Generate a strong token with `openssl rand -hex 32` and export it before `tlsctl serve` or `docker compose up`. `GET /api/v1/status` and `/metrics` remain open by design (Prometheus/dashboard bootstrap) and expose operational state only — never credentials or the audit trail.

### Q18. How does the lab defend against resource-exhaustion and tampered runtime state?
- **Bounded gateway reads:** upstream responses are capped at 1 MiB (`MAX_RESPONSE_BYTES` in `gateway.py`); exceeding the cap aborts the connection and feeds the circuit-breaker failure counter instead of buffering unbounded data.
- **PKI bundle integrity:** before reusing a persisted certificate bundle, `certs.py` verifies the leaf was signed by the persisted Root CA and that `server.key` matches `server.crt`; a swapped key or rogue certificate triggers full regeneration.
- **Graceful degradation:** malformed integer flag values fall back to safe defaults, and a corrupted audit-log tail warns on stderr and resumes from genesis — the hash chain then visibly reports `TAMPERED` on the next `tlsctl audit verify` instead of the process crashing.

### Q19. Is there a narrated version of the demo video?
Yes. [`docs/videos/tls-killswitch-demo-narrated.mp4`](videos/tls-killswitch-demo-narrated.mp4) (3:52, 5.8 MB, 1280×720 H.264 + AAC) speaks every overlay dialog aloud — 13 edge-tts voice-over segments covering the intro, all 6 stages, the handshake-failure and canary-probe flash dialogs, and the forensics outro — and each dialog now drops a **bouncing, theme-colored arrow pointer** plus a glow spotlight on the console section it explains (visible to live console users too, per [ADR-0009](adr/0009-narrated-demo-video-pipeline-and-presenter-pointer-overlays.md)).

Regenerate both artifacts locally (dev-only dependencies, installed in the project venv):
```bash
uv pip install --python .venv/bin/python playwright edge-tts
.venv/bin/python scripts/generate_narration.py                 # cached MP3s + durations.json
.venv/bin/python scripts/record_demo_video.py \
    --output docs/videos/tls-killswitch-demo-narrated.mp4 \
    --narration-dir docs/videos/narration
```
Pipeline details, the segment timeline, and troubleshooting (edge-tts 403/1006 backoff, static-hold frame capture) live in [docs/videos/NARRATION.md](videos/NARRATION.md).
