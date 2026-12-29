# ADR-0005: Multi-Arch Hardened Container Pipeline & GHCR Provenance

- **Status:** Accepted
- **Date:** 2026-12-29
- **Deciders:** Jeff Soehner, Platform Security Engineering

## Context

Running `tls-killswitch-lab` reproducibly across laptops, labs, and CI pipelines requires a published container image that adheres to organizational container-security policies (`okf:conjur_pki_key_permissions_and_nonroot_container_standard` and `okf:github_actions_security_governance_standard`). A naive single-stage Dockerfile risks leaking build caches, running with excessive privileges, or publishing untested/unscanned images to `ghcr.io`.

## Decision

1. **Hardened Multi-Stage Non-Root Image (`Dockerfile` + `.dockerignore`):**
   - Stage 1 (`builder` on `python:3.12-slim`) installs `cryptography` and `openfeature-sdk` into `/opt/venv` and strips doc/cache bloat.
   - Stage 2 (`runtime` on `python:3.12-slim`) copies `/opt/venv`, `src/`, and `run_demo.sh` owned by `root:root` (read-only at runtime), sets OCI metadata labels linking the package to `jsoehner/tls-killswitch-lab`, creates unprivileged `appuser:appgroup` (`10001:10001`), restricts write ownership strictly to `/app/config`, `/app/logs`, and `/app/.runtime_certs` (`chmod 0700`), and executes as `USER appuser`.
2. **Pre-Publish Verification Gate (`.github/workflows/container-publish.yml`):**
   - Builds a local `linux/amd64` test image before publishing.
   - Asserts `uid=10001(appuser)` non-root identity.
   - Executes the full 6-stage real-wire demo (`/app/run_demo.sh`) inside the container.
   - Launches the live server and smoke-tests `/api/v1/status` and Prometheus `/metrics`.
   - Scans the image with Trivy (`CRITICAL,HIGH`, `ignore-unfixed: true`, `exit-code: 1`).
3. **Multi-Arch Publishing & Supply Chain Integrity:**
   - Publishes `linux/amd64` and `linux/arm64` manifests to `ghcr.io/jsoehner/tls-killswitch-lab` on pushes to `main` and `v*` tags (pull requests build, test, and scan only without pushing).
   - Enables BuildKit `sbom: true`, `provenance: mode=max`, and GitHub SLSA Build Provenance attestation (`actions/attest-build-provenance`).
   - Pins every GitHub Action to a live-verified 40-character commit SHA (Node 24 compatible) and passes dynamic metadata via `env:` instead of inline shell interpolation.

## Consequences

- **Positive:** Anyone can pull and run the verified, signed multi-arch container image from `ghcr.io/jsoehner/tls-killswitch-lab:latest` on Intel/AMD or Apple Silicon/ARM64 hosts with cryptographic provenance verification (`gh attestation verify`).
- **Negative:** Multi-arch QEMU emulation increases publish workflow duration compared to single-arch builds (mitigated via GitHub Actions BuildKit layer caching).
- **Mitigation:** Fast `build-and-verify` checks run natively on `linux/amd64` first and fail fast before invoking multi-arch publishing.
