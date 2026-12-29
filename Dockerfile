# syntax=docker/dockerfile:1.7

# ---------------------------------------------------------------------------
# Stage 1: Hardened Wheel Builder (Chainguard Wolfi -dev, digest-pinned)
# ---------------------------------------------------------------------------
FROM cgr.dev/chainguard/python:latest-dev@sha256:2587e6c07344ac9d27ee0e920a4bb30e528de6c412507274bb03f6eab44bc9d4 AS builder

# Builder stage only; final runtime stage executes as unprivileged USER 65532:65532
# hadolint ignore=DL3002
USER root
ENV PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# Install prebuilt binary wheels into /opt/site-packages so zero pip/wheel/venv
# tooling enters the runtime image (retains .dist-info for SBOM/CBOM accuracy).
# hadolint ignore=DL3013
RUN pip install --no-cache-dir --only-binary=:all: \
        --target=/opt/site-packages \
        "cryptography>=42.0.0" \
        "openfeature-sdk>=0.7.0" \
    && find /opt/site-packages -type d -name "__pycache__" -prune -exec rm -rf {} +

COPY config/ /staging/config/
RUN mkdir -p /staging/logs /staging/.runtime_certs \
    && chown -R 65532:65532 /staging/config /staging/logs /staging/.runtime_certs \
    && chmod 0700 /staging/.runtime_certs

# ---------------------------------------------------------------------------
# Stage 2: Zero-CVE Distroless Runtime (no shell, no pkg manager, no pip)
# ---------------------------------------------------------------------------
FROM cgr.dev/chainguard/python:latest@sha256:1ccdc81a814b6a13da65351931e0c3c92ebf41d7d300388c2d195c64e05572a7 AS runtime

LABEL org.opencontainers.image.title="tls-killswitch-lab" \
      org.opencontainers.image.description="Runtime TLS 1.3 kill switch with atomic TLS 1.2 (PFS) fallback, isolated canary probing, OpenFeature flags, and hash-chained audit logging." \
      org.opencontainers.image.source="https://github.com/jsoehner/tls-killswitch-lab" \
      org.opencontainers.image.url="https://github.com/jsoehner/tls-killswitch-lab" \
      org.opencontainers.image.base.name="cgr.dev/chainguard/python:latest" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src:/opt/site-packages

WORKDIR /app

# Root-owned immutable runtime dependencies and application source
COPY --from=builder --chown=0:0 /opt/site-packages /opt/site-packages
COPY --chown=0:0 src/ /app/src/

# Writable runtime state directories owned solely by nonroot (65532:65532)
COPY --from=builder --chown=65532:65532 /staging/config /app/config
COPY --from=builder --chown=65532:65532 /staging/logs /app/logs
COPY --from=builder --chown=65532:65532 /staging/.runtime_certs /app/.runtime_certs

USER 65532:65532

EXPOSE 8080 19443

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/usr/bin/python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/api/v1/status', timeout=3)"]

ENTRYPOINT ["/usr/bin/python"]
CMD ["-m", "tls_killswitch.cli", "serve", "--host", "0.0.0.0", "--port", "8080", "--upstream-port", "19443"]
