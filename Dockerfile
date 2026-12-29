# syntax=docker/dockerfile:1.7

# ---------------------------------------------------------------------------
# Stage 1: Dependency Builder
# ---------------------------------------------------------------------------
FROM python:3.12-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN python3 -m venv /opt/venv
ENV PATH="/opt/venv/bin:${PATH}"

RUN pip install --no-cache-dir \
        "cryptography>=42.0.0" \
        "openfeature-sdk>=0.7.0" \
    && rm -rf /opt/venv/share/doc /root/.cache

# ---------------------------------------------------------------------------
# Stage 2: Minimal Hardened Non-Root Runtime
# ---------------------------------------------------------------------------
FROM python:3.12-slim AS runtime

LABEL org.opencontainers.image.title="tls-killswitch-lab" \
      org.opencontainers.image.description="Runtime TLS 1.3 kill switch with atomic TLS 1.2 (PFS) fallback, isolated canary probing, OpenFeature flags, and hash-chained audit logging." \
      org.opencontainers.image.source="https://github.com/jsoehner/tls-killswitch-lab" \
      org.opencontainers.image.url="https://github.com/jsoehner/tls-killswitch-lab" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:${PATH}" \
    PYTHONPATH=/app/src

WORKDIR /app

# Copy pre-built virtual environment owned by root:root (read-only to appuser)
COPY --from=builder /opt/venv /opt/venv

# Dedicated unprivileged runtime user (okf:conjur_pki_key_permissions_and_nonroot_container_standard)
RUN groupadd --system --gid 10001 appgroup \
    && useradd --system --uid 10001 --gid appgroup --home /app --shell /usr/sbin/nologin appuser

# Application source & demo runner remain root-owned (immutable at runtime)
COPY --chown=root:root src/ ./src/
COPY --chown=root:root run_demo.sh ./run_demo.sh
RUN chmod 0755 /app/run_demo.sh

# Writable runtime directories only: config, audit logs, and ephemeral certs (0700)
COPY config/ ./config/
RUN mkdir -p /app/logs /app/.runtime_certs \
    && chown -R appuser:appgroup /app/config /app/logs /app/.runtime_certs \
    && chmod 0700 /app/.runtime_certs

USER appuser

EXPOSE 8080 19443

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/api/v1/status', timeout=3)"

CMD ["python3", "-m", "tls_killswitch.cli", "serve", "--host", "0.0.0.0", "--port", "8080", "--upstream-port", "19443"]
