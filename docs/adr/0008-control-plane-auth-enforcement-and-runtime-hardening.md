# ADR-0008: Control-Plane Auth Enforcement, Bounded Resource Consumption & PKI Bundle Integrity

- **Status:** Accepted
- **Date:** 2027-01-01
- **Deciders:** Jeff Soehner, Platform Security Engineering

## Context

A post-release security review of the hardened control plane identified seven gaps against `okf:enterprise_production_security_hardening_standard`:

1. **Unauthenticated remote control (HIGH):** The container image binds the control plane to `0.0.0.0:8080` and `docker-compose.yml` defaults `TLS_KILLSWITCH_ADMIN_TOKEN` to empty, so any network peer could silently trip, restore, or reset the TLS kill switch — a transport-security denial-of-service and downgrade-enabling vector — with no startup warning.
2. **Audit-trail exposure (MEDIUM):** `GET /api/v1/audit` remained unauthenticated even when a token was configured, leaking actors, reasons, and ticket ids from the forensic log.
3. **Unbounded response reads (MEDIUM):** `TlsGatewayClient.send_request()` drained upstream responses in an unbounded `recv()` loop, letting a compromised or malicious upstream exhaust gateway memory.
4. **Unverified PKI reuse (LOW):** `ensure_ephemeral_pki()` reused an existing bundle based only on file presence and expiry — a swapped private key or rogue leaf certificate in the writable runtime cert directory would be silently trusted.
5. **Crash-prone flag evaluation (LOW):** Malformed integer flag values raised unhandled exceptions inside live request threads.
6. **Crash-prone audit resume (LOW):** A corrupted tail line in the audit JSONL crashed startup with a raw traceback.
7. **Unnecessary flagd exposure (LOW):** The optional `flagd` sidecar published its gRPC port on all interfaces although the lab never connects to it over the network.

## Decision

1. **External-bind auth enforcement (`control_server.py`):** When the control plane binds any non-loopback address without `TLS_KILLSWITCH_ADMIN_TOKEN`, the server prints a prominent stderr warning; setting `TLS_KILLSWITCH_REQUIRE_ADMIN_TOKEN=1` escalates the condition to a hard `RuntimeError` that refuses startup. `docker-compose.yml` defaults the requirement to `1` (overridable to `0` only on trusted, isolated LANs).
2. **Audit trail protection (`control_server.py` + `static/app.js`):** `GET /api/v1/audit` now enforces the same constant-time (`hmac.compare_digest`) Bearer gate as mutating endpoints. `GET /api/v1/status` and `/metrics` intentionally remain bootstrappable without credentials (operational state only, never credentials or the full audit trail); the dashboard sends the Bearer token on audit polls and surfaces a 401 unlock prompt.
3. **Bounded gateway reads (`gateway.py`):** Upstream responses are capped at `MAX_RESPONSE_BYTES = 1 MiB`; exceeding the cap aborts the connection and feeds the existing failure counter/circuit breaker instead of buffering unbounded data.
4. **PKI bundle integrity verification (`certs.py`):** Before reusing a persisted bundle, the code verifies (a) the leaf certificate was actually signed by the persisted Root CA (`verify_directly_issued_by`) and (b) `server.key`'s public key matches `server.crt`'s public key (constant-time byte comparison). Any inconsistency triggers full regeneration.
5. **Resilient evaluation & resume (`flag_provider.py`, `audit_log.py`):** Malformed int flag shapes fall back to safe defaults instead of raising; a corrupted audit tail logs a stderr warning and resumes from genesis so the next appended event visibly breaks the chain and `verify_chain()` reports `TAMPERED` rather than the process crashing.
6. **Least-exposure compose networking (`docker-compose.yml`):** The `flagd` gRPC port binds to `127.0.0.1` only.

## Consequences

- **Positive:** No network peer can remotely mutate transport security or read the forensic audit trail without a token; memory-exhaustion and tampered-certificate-bundle vectors are closed; malformed runtime state degrades gracefully instead of crashing live request threads.
- **Negative:** `docker compose up` now fails fast without `TLS_KILLSWITCH_ADMIN_TOKEN` (documented; `openssl rand -hex 32` generates one, and `TLS_KILLSWITCH_REQUIRE_ADMIN_TOKEN=0` is the documented LAN-demo escape hatch). `/metrics` and `/api/v1/status` stay unauthenticated by design for Prometheus and dashboard bootstrap.
- **Mitigation:** The stderr warning on unauthenticated external binds is loud and visible in container logs; the README, FAQ (Q17–Q18), and compose comments document the token workflow end-to-end. Regression coverage lives in `tests/test_control_server.py`, `tests/test_certs_integrity.py`, and `tests/test_flag_provider_resilience.py`.