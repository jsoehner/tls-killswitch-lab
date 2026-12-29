# Production Deployment Patterns

`tls-killswitch-lab` implements the kill-switch pattern in pure Python so you can observe real handshakes locally in seconds. Below are the exact production equivalents for common edge proxies, service meshes, and Kubernetes control planes.

---

## 1. CNCF OpenFeature + `flagd` (Kubernetes / Docker)

This repository already ships [`config/flagd.json`](../config/flagd.json) and a sidecar definition in [`docker-compose.yml`](../docker-compose.yml).

```bash
# Start both the lab console and the CNCF flagd OpenFeature sidecar
docker compose up --build
```

In production Kubernetes clusters:
- Store `flagd.json` in a GitOps-managed `ConfigMap` (or OpenFeature Operator `FeatureFlag` CRD).
- Evaluate `tls-1-3-kill-switch` via the vendor-neutral OpenFeature SDK in your service (Python, Go, Java, .NET, Node.js).
- Attach an incident runbook linking every flag flip to a change ticket (`metadata.ticket_id`) and audit webhook.

---

## 2. Envoy Proxy (Dynamic xDS / SDS Hot-Reload)

Envoy supports zero-restart TLS parameter updates via xDS (`TransportSocket` / `UpstreamTlsContext`):

```yaml
# Target Profile: TLS 1.3 Strict
common_tls_context:
  tls_params:
    tls_minimum_protocol_version: TLSv1_3
    tls_maximum_protocol_version: TLSv1_3
```

```yaml
# Kill Switch Profile: TLS 1.2 PFS-Only Fallback
common_tls_context:
  tls_params:
    tls_minimum_protocol_version: TLSv1_2
    tls_maximum_protocol_version: TLSv1_2
    cipher_suites:
      - ECDHE-ECDSA-AES256-GCM-SHA384
      - ECDHE-RSA-AES256-GCM-SHA384
      - ECDHE-ECDSA-CHACHA20-POLY1305
      - ECDHE-RSA-CHACHA20-POLY1305
      - ECDHE-ECDSA-AES128-GCM-SHA256
      - ECDHE-RSA-AES128-GCM-SHA256
```

Use Envoy's active health checker with a separate TLS 1.3 upstream cluster to perform **isolated canary probes** before flipping the control-plane route back to TLS 1.3 strict.

---

## 3. NGINX (Graceful Config Reload)

Keep two mutually exclusive include snippets under version control and flip a symlink + `nginx -t && nginx -s reload`:

```nginx
# /etc/nginx/snippets/tls-13-strict.conf
proxy_ssl_protocols TLSv1.3;
proxy_ssl_verify on;
```

```nginx
# /etc/nginx/snippets/tls-12-pfs-fallback.conf
proxy_ssl_protocols TLSv1.2;
proxy_ssl_ciphers ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256;
proxy_ssl_verify on;
```

Always run `nginx -t` and log the symlink flip with the operator identity and ticket ID before calling `nginx -s reload`.

---

## 4. HAProxy (Runtime API / Config Swap)

In HAProxy 2.6+, configure named `backend` definitions or update `ssl-min-ver` / `ssl-max-ver` with strict PFS ciphers:

```haproxy
# Fallback backend pinned to TLS 1.2 PFS-only AEAD
backend upstream_tls12_pfs_fallback
    server api1 upstream.example.internal:443 ssl verify required ca-file /etc/ssl/certs/ca-bundle.crt ssl-min-ver TLSv1.2 ssl-max-ver TLSv1.2 ciphers ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256
```

Route traffic between `upstream_tls13_strict` and `upstream_tls12_pfs_fallback` using an ACL backed by a dynamic map file updated through HAProxy's Runtime API (`set map`).

---

## 5. Alerting & SLO Recommendations

Using the Prometheus metrics emitted at `/metrics`:

| Alert Name | Expression | Severity | Action |
| :--- | :--- | :--- | :--- |
| `TlsKillSwitchFallbackActive` | `tls_killswitch_fallback_active == 1` for `15m` | Warning | Ensure vendor ticket exists and remediation has an owner. |
| `TlsKillSwitchFallbackStale` | `tls_killswitch_fallback_active == 1` for `7d` | Critical | Escalate to Security Architecture; fallback must not become permanent. |
| `TlsKillSwitchAuditChainBroken` | `tls_killswitch_audit_chain_valid == 0` | Critical | Page Incident Response; investigate log tampering or disk corruption. |
| `TlsKillSwitchPolicyBlockSpike` | `increase(tls_killswitch_policy_blocks_total[15m]) > 0` | Info | Review premature reintroduction attempt in audit log. |
