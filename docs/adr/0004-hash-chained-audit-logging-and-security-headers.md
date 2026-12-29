# ADR-0004: Hash-Chained Audit Logging & Defense-in-Depth Headers

- **Status:** Accepted
- **Date:** 2026-12-29
- **Deciders:** Jeff Soehner, Platform Security Engineering

## Context

Security compliance frameworks (SOC 2, PCI-DSS v4.0, ISO 27001) and incident-response postmortems require indisputable evidence of *who* changed transport security posture, *when* it happened, *why* (including ticket reference), and *what* wire protocol/cipher was actually negotiated. Standard plain-text log files can be silently edited or truncated. In addition, the interactive educational control server must align with `okf:enterprise_production_security_hardening_standard`.

## Decision

1. **Tamper-evident SHA-256 hash chaining (`src/tls_killswitch/audit_log.py`):** Every lifecycle, traffic, canary, and policy-block event is serialized deterministically (`sort_keys=True`) and linked via `prev_hash` -> `event_hash = SHA256(canonical_json)`. On process restart, the logger resumes from the tail record's `seq` and `event_hash`. Both `tlsctl audit verify` and the web UI continuously verify chain integrity.
2. **Zero hardcoded credentials & optional Bearer auth:** Mutating `POST /api/v1/*` endpoints on `control_server.py` enforce constant-time `hmac.compare_digest` Bearer token validation whenever `TLS_KILLSWITCH_ADMIN_TOKEN` is configured via environment variable.
3. **Mandatory HTTP security headers:** Both `control_server.py` and `upstream_service.py` emit:
   - `Content-Security-Policy` (no inline JS/CSS in the dashboard)
   - `Strict-Transport-Security: max-age=31536000; includeSubDomains`
   - `X-Content-Type-Options: nosniff`
   - `X-Frame-Options: DENY`
4. **Ephemeral PKI hygiene:** `certs.py` generates short-lived ECDSA P-384 certificates (with RSA-4096 fallback per `okf:vaultpki_pqc_mldsa_and_rsa_fallback_architecture`) in a gitignored directory and discards the CA private key immediately after signing.

## Consequences

- **Positive:** Any post-hoc edit, insertion, or deletion in `logs/tls_killswitch_audit.jsonl` breaks the SHA-256 chain and is detected immediately; zero private keys or static tokens exist in the repository.
- **Negative:** Local JSONL chaining protects against accidental or naive tampering; an attacker with full root access could rewrite the entire file from genesis unless hashes are anchored externally.
- **Mitigation:** Ship `head_hash` to an immutable SIEM / WORM bucket or append-only syslog target in production environments.
