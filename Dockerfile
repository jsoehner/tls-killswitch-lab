FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src

WORKDIR /app

# Create non-root runtime user
RUN groupadd --system --gid 10001 appgroup \
    && useradd --system --uid 10001 --gid appgroup --home /app --shell /usr/sbin/nologin appuser

COPY pyproject.toml requirements.txt README.md ./
RUN pip install --no-cache-dir cryptography>=42.0.0 openfeature-sdk>=0.7.0

COPY src/ ./src/
COPY config/ ./config/
COPY run_demo.sh ./run_demo.sh

RUN mkdir -p /app/logs /app/.runtime_certs \
    && chmod +x /app/run_demo.sh \
    && chown -R appuser:appgroup /app

USER appuser

EXPOSE 8080 19443

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/api/v1/status', timeout=3)"

CMD ["python3", "-m", "tls_killswitch.cli", "serve", "--host", "0.0.0.0", "--port", "8080", "--upstream-port", "19443"]
