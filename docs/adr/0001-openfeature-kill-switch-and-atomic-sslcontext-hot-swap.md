# ADR-0001: OpenFeature Kill Switch & Atomic `SSLContext` Hot-Swap

- **Status:** Accepted
- **Date:** 2026-12-29
- **Deciders:** Jeff Soehner, Platform Security Engineering

## Context

When rolling out strict TLS 1.3 enforcement across distributed services, upstream dependencies (legacy load balancers, middleboxes, partner APIs, or vendor HSM appliances) can fail unexpectedly during TLS 1.3 negotiation. Requiring a full application redeploy or container restart to fall back to TLS 1.2 introduces unacceptable recovery time objectives (RTO) and often triggers cascading outages.

## Decision

We decouple transport security profile selection from process lifecycle by combining:

1. **Vendor-neutral OpenFeature flag evaluation** (`src/tls_killswitch/flag_provider.py`): wraps a hot-reloading JSON policy store (`config/flags.json`) behind a CNCF OpenFeature `AbstractProvider` when `openfeature-sdk` is installed, with an identical stdlib fallback for minimal runtimes. A drop-in CNCF `flagd` configuration (`config/flagd.json`) is included for Kubernetes/Docker deployments.
2. **Atomic `SSLContext` hot-swap** (`DynamicSslContextManager` in `src/tls_killswitch/tls_policy.py`): constructs a brand-new, pre-validated `ssl.SSLContext` outside the hot path and swaps the object reference under an `RLock`. Existing in-flight sockets drain cleanly on their original context while new connections immediately use the updated profile.
3. **Dual trigger paths**: supports automatic tripping via a consecutive-failure circuit breaker, manual operator CLI/API activation, and out-of-band GitOps edits to `config/flags.json`.

## Consequences

- **Positive:** Sub-millisecond zero-restart failover between `TLS_1_3_STRICT` and `TLS_1_2_PFS_FALLBACK`; works identically across local dev, CI, Docker Compose (`flagd`), and minimal Python runtimes.
- **Negative:** Requires monitoring `tls_killswitch_fallback_active` so fallback mode does not quietly become permanent after an incident resolves.
- **Mitigation:** Prometheus metrics (`/metrics`) and hash-chained audit logs clearly alert and attribute every transition.
