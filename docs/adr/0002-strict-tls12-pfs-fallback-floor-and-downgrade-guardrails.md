# ADR-0002: Strict TLS 1.2 (PFS) Fallback Floor & Downgrade Guardrails

- **Status:** Accepted
- **Date:** 2026-12-29
- **Deciders:** Jeff Soehner, Platform Security Engineering

## Context

An unconstrained TLS fallback ("just turn off TLS 1.3 and accept defaults") frequently creates two severe vulnerabilities:

1. **Silent weakening:** Default OpenSSL cipher lists on older systems or misconfigured proxies may expose Static RSA (`kRSA`, lacking Perfect Forward Secrecy), CBC suites (BEAST/Lucky13), or TLS 1.0/1.1.
2. **OpenSSL `!RSA` footgun:** Operators attempting to remove static RSA sometimes write `!RSA` in OpenSSL cipher strings, accidentally stripping `ECDHE-RSA-*` authentication and breaking legitimate TLS 1.2 servers.
3. **Middlebox protocol-version mismatch:** Leaving `maximum_version = TLSv1_3` during fallback still sends a TLS 1.3 `ClientHello`, which breaks ossified middleboxes and vendor appliances that drop or reset TLS 1.3 handshakes.

## Decision

When the kill switch engages `TLS_1_2_PFS_FALLBACK`:

1. **Explicit version pinning:** Both `minimum_version` and `maximum_version` are set to `ssl.TLSVersion.TLSv1_2` so broken TLS 1.3 endpoints receive a clean TLS 1.2 `ClientHello`.
2. **Explicit 6-suite PFS + AEAD allowlist:**
   - `ECDHE-ECDSA-AES256-GCM-SHA384`
   - `ECDHE-RSA-AES256-GCM-SHA384`
   - `ECDHE-ECDSA-CHACHA20-POLY1305`
   - `ECDHE-RSA-CHACHA20-POLY1305`
   - `ECDHE-ECDSA-AES128-GCM-SHA256`
   - `ECDHE-RSA-AES128-GCM-SHA256`
3. **Hard programmatic guardrail (`validate_transport_policy`):** Rejects any configuration below `TLSv1.2`, any non-PFS key exchange, any CBC/RC4/3DES/MD5/SHA-1 suite, or any empty allowlist by raising `SecurityPolicyViolation`.

## Consequences

- **Positive:** Preserves Perfect Forward Secrecy and authenticated encryption (AEAD) even during degraded fallback operations; prevents accidental downgrade below TLS 1.2 PFS.
- **Negative:** Cannot interoperate with genuinely obsolete TLS 1.0/1.1 or Static-RSA-only endpoints.
- **Mitigation:** Obsolete non-PFS endpoints represent an unacceptable security exposure and must be isolated or remediated rather than weakening the runtime floor.
