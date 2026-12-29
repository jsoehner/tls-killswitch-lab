# Educational Guide — Safe TLS 1.3 Kill Switch & TLS 1.2 (PFS) Fallback

This guide explains *why* organizations need a governed TLS 1.3 kill switch, *how* to avoid common downgrade footguns, and *how* to verify every stage on the wire before promoting traffic back to TLS 1.3.

![6-Stage TLS 1.3 Kill Switch & Fallback Lifecycle](images/tls-fallback-lifecycle.png)

---

## 1. Why TLS 1.3 Transitions Fail in Production

Even though TLS 1.3 (RFC 8446) has been standardized since 2018, enforcing **TLS 1.3-only** against external APIs, partner banks, legacy SaaS vendors, or internal appliances regularly breaks in production for five reasons:

1. **Middlebox ossification:** Deep-packet inspection firewalls, older WAFs, and NAT appliances may drop or reset `ClientHello` frames containing TLS 1.3 extensions.
2. **Upstream library regressions:** A vendor patch or proxy upgrade can temporarily misconfigure ALPN, key shares (`X25519`/`P-384`), or HelloRetryRequest handling.
3. **HSM / mTLS firmware gaps:** Hardware security modules and older load balancers may support TLS 1.2 ECDHE cleanly while failing under TLS 1.3 session-ticket or post-quantum hybrid `X25519MLKEM768` ClientHello sizes.
4. **Slow recovery without a kill switch:** If TLS protocol selection is hardcoded into a container image or deployment manifest, rolling back requires CI builds, approvals, and pod restarts—turning a 5-second failover into a 45-minute outage.
5. **Unsafe ad-hoc rollbacks:** During an incident, engineers under pressure often widen TLS config to "whatever works," accidentally allowing **TLS 1.0/1.1**, **Static RSA (`kRSA`)**, or **CBC/SHA-1** suites that stay enabled for years.

A **pre-installed, tested kill switch** solves both availability and security: teams can roll back in milliseconds *only* to a pre-approved **TLS 1.2 with strict Perfect Forward Secrecy (PFS)** floor, while keeping audit evidence intact.

---

## 2. Transport Security Posture Comparison

![Transport Security Posture Comparison](images/tls13-vs-tls12-pfs-comparison.png)

| Attribute | TLS 1.3 Strict (Target) | TLS 1.2 PFS-Only (Fallback) | Legacy Suites (Blocked) |
| :--- | :--- | :--- | :--- |
| **Protocol Versions** | `TLSv1.3` only | `TLSv1.2` (`min=1.2, max=1.2`) | TLS 1.0 / TLS 1.1 / SSLv3 |
| **Round Trips** | 1-RTT (faster) | 2-RTT | 2-RTT+ |
| **Forward Secrecy (PFS)** | Mandatory by spec | Enforced (`ECDHE-` only) | Missing (`Static RSA` / `kRSA`) |
| **Encryption Construction** | AEAD only (`AES-GCM`, `ChaCha20-Poly1305`) | Explicit AEAD allowlist only | CBC, RC4, 3DES, NULL |
| **Handshake Privacy** | Encrypted after `ServerHello` | Certificate sent in cleartext | Mostly cleartext |
| **Post-Quantum Ready** | Yes (`X25519MLKEM768`, `SecP384r1MLKEM1024`) | No | No |
| **Runtime Status** | **Default Enforced** | **Kill Switch Fallback Only** | **Raises `SecurityPolicyViolation`** |

---

## 3. Three Critical Engineering Details (and Common Footguns)

### Footgun 1: Leaving `maximum_version = TLSv1_3` During Fallback
During normal operation, TLS 1.3 clients offer TLS 1.3 and servers fall back gracefully if both sides are healthy. **When an upstream or middlebox actively chokes on a TLS 1.3 `ClientHello`**, simply lowering `minimum_version = TLSv1_2` does *not* help—the client still sends a TLS 1.3 `ClientHello` and still hits the bug.

In `src/tls_killswitch/tls_policy.py`, `TLS_1_2_PFS_FALLBACK` intentionally sets **both** bounds:
```python
ctx.minimum_version = ssl.TLSVersion.TLSv1_2
ctx.maximum_version = ssl.TLSVersion.TLSv1_2
ctx.set_ciphers(TLS12_PFS_AEAD_CIPHERS)
```

### Footgun 2: Writing `!RSA` in OpenSSL Cipher Strings
In OpenSSL cipher syntax, `RSA` matches *both* static RSA key exchange (`kRSA`) **and** ephemeral ECDHE authenticated with RSA certificates (`ECDHE-RSA-*`). Writing `!RSA` silently breaks every TLS 1.2 server that holds an RSA leaf certificate!

Instead, `tls-killswitch-lab` uses an **explicit 6-suite allowlist** containing only `ECDHE-*` + AEAD suites (`GCM` / `POLY1305`), paired with unit tests verifying that `ECDHE-RSA-*` is allowed while `RSA-AES256-GCM-SHA384`, `AES256-GCM-SHA384`, `kRSA`, `CBC`, and `SHA-1` raise `SecurityPolicyViolation`.

### Footgun 3: Testing Recovery With Live Customer Traffic
Flipping production traffic back to TLS 1.3 before confirming upstream stability causes **protocol flapping**—especially when an upstream vendor has a rolling deployment across multiple nodes (e.g., 1 node patched, 3 nodes still broken).

`KillSwitchController.run_canary_probe()` avoids this by:
1. Constructing a **disposable, isolated `TLS_1_3_STRICT` `SSLContext`**.
2. Sending `GET /health` to the upstream **without touching the live `DynamicSslContextManager`**.
3. Requiring **3 consecutive passes** (`tls-canary-required-passes = 3`) before `reintroduce_tls13()` is allowed. Any single failure resets the counter to `0`.

---

## 4. Walking Through the 6-Stage Lifecycle

Run `./run_demo.sh` to watch all six stages execute against a real multi-threaded local OpenSSL server:

```text
Stage 1: TLS 1.3 Steady State
  -> Live request negotiates TLSv1.3 / TLS_AES_256_GCM_SHA384 (PFS=True)

Stage 2: Upstream Regression (tls13_broken)
  -> 3 consecutive real [SSL: TLSV1_ALERT_PROTOCOL_VERSION] failures
  -> Circuit breaker auto-trips kill switch & atomically swaps SSLContext

Stage 3: Safe TLS 1.2 (PFS) Fallback Traffic
  -> Zero process restart; live request succeeds on TLSv1.2 / ECDHE-ECDSA-AES256-GCM-SHA384 (PFS=True)

Stage 4: Isolated Canary Failure & Policy Guardrail
  -> Isolated TLS 1.3 canary fails (0/3); live traffic stays healthy on TLS 1.2 PFS
  -> Premature reintroduce_tls13() is blocked and logged as POLICY_VIOLATION_BLOCKED

Stage 5: Upstream Remediated (tls13_healthy)
  -> 3/3 consecutive isolated TLS 1.3 canary probes pass

Stage 6: Controlled TLS 1.3 Reintroduction & Audit Verification
  -> Traffic atomically returns to TLSv1.3 / TLS_AES_256_GCM_SHA384
  -> SHA-256 hash-chained JSONL audit log verifies VALID end-to-end
```

### Interactive Browser Walkthrough

Prefer to explore step by step in a browser? Launch the CSP-strict console with isolated ephemeral state:

```bash
# Local Python runtime (auto-opens http://127.0.0.1:8080)
./run_demo.sh --browser

# Signed --read-only Chainguard distroless GHCR container
./run_demo.sh --browser --run-container
```

![Interactive Browser Console Overview](images/tls-interactive-browser-console.png)

Use the **6-Stage Guided Walkthrough** and **Auto-Play 6-Stage Tour** (with **colorful floating overlay dialogs**, spotlight highlights, **The Problem / The Solution / Live Wire Evidence** callouts, selectable `8s` / `6s` / `3.5s` / `Manual` reading pace, and **Pause / Resume / Next** controls), watch the live **SVG Architecture & Wire-Flow Diagram** flip between TLS 1.3 and TLS 1.2 (PFS), toggle the **1 req/s Live Traffic Generator**, trigger real downgrade rejections via the **Policy Downgrade Guardrail Tester** (`TLS 1.0`, `TLS 1.1`, `Static RSA`, `CBC/SHA-1`, `RC4`, and premature restore), and inspect every hash-chain link and OpenFeature flag in the forensics panel.

![Guided Tour Overlay Dialogs](images/tls-guided-tour-overlay.png)

> **No-setup video walkthrough:** Watch or share the 58-second 720p H.264 recording at [`videos/tls-killswitch-demo.mp4`](videos/tls-killswitch-demo.mp4) (re-record with `python3 scripts/record_demo_video.py`).

---

## 5. Tamper-Evident Audit Logging (Why Hash Chaining Matters)

Every state change, handshake error, canary result, and blocked premature restore is written to `logs/tls_killswitch_audit.jsonl`:

```mermaid
flowchart LR
    G["Genesis\n0000...0000"] --> E1["Seq #1\nKILLSWITCH_INSTALLED\nhash_1"]
    E1 --> E2["Seq #2\nTRAFFIC_OK (TLSv1.3)\nprev=hash_1 -> hash_2"]
    E2 --> E3["Seq #3\nKILLSWITCH_TRIPPED_AUTO\nprev=hash_2 -> hash_3"]
    E3 --> E4["Seq #4\nTLS13_REINTRODUCED\nprev=hash_3 -> hash_4"]
```

If someone edits a single character of any historical record (for example, changing `reason` or deleting a failed canary probe), `tlsctl audit verify` immediately flags the exact `broken_seq` where the SHA-256 chain diverges.

In production, ship the latest `head_hash` periodically to an immutable SIEM, S3 Object Lock bucket, or append-only syslog receiver to defeat even privileged host-level log rewriting.

---

## 6. Relationship to Post-Quantum Cryptography (PQC) Readiness

This same kill-switch pattern applies directly to **Post-Quantum Cryptography (PQC) migrations**—for example, toggling hybrid key exchange (`X25519MLKEM768` -> `P-384` / `ECDHE`) or certificate signing hierarchies (`ML-DSA-65` -> `RSA-4096`, as standardized in `vaultpki` fallback patterns) when encountering middleboxes that drop oversized hybrid `ClientHello` packets.
