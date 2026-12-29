# ADR-0003: Isolated Canary Probing Before TLS 1.3 Reintroduction

- **Status:** Accepted
- **Date:** 2026-12-29
- **Deciders:** Jeff Soehner, Platform Security Engineering

## Context

After an incident trips the TLS 1.3 kill switch, blindly flipping live traffic back to TLS 1.3 to "check if the vendor fixed it" risks causing a second outage or flapping between protocols on intermittent upstream failures (e.g., mixed backend fleet behind a load balancer where only 1 of 4 nodes was patched).

## Decision

Reintroducing TLS 1.3 is gated behind **isolated canary probes**:

1. **Zero mutation of live traffic:** `KillSwitchController.run_canary_probe()` constructs a separate, disposable `TLS_1_3_STRICT` `SSLContext` to test `GET /health` against the upstream while live production requests continue uninterrupted on `TLS_1_2_PFS_FALLBACK`.
2. **Consecutive pass gate:** By default, `tls-canary-required-passes = 3` consecutive isolated TLS 1.3 probes must succeed and prove `protocol == "TLSv1.3"` and `pfs_verified == True`. Any single failure resets the pass counter to `0`.
3. **Policy enforcement:** Calling `reintroduce_tls13()` before reaching the required consecutive passes raises `RuntimeError`, increments `tls_killswitch_policy_blocks_total`, and logs `POLICY_VIOLATION_BLOCKED` to the audit chain (unless an operator explicitly passes `force=True` with documented incident justification).

## Consequences

- **Positive:** Eliminates speculative rollback testing against live customer traffic and catches partially patched upstream fleets before promotion.
- **Negative:** Slightly longer recovery lead time (waiting for N consecutive health probes) during non-emergency restoration.
- **Mitigation:** Threshold is dynamically configurable via `tls-canary-required-passes` in `config/flags.json`.
