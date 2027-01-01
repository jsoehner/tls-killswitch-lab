"""Real TLS client/proxy gateway executing requests through the active SSLContext."""

from __future__ import annotations

import json
import socket
import ssl
import time
from dataclasses import dataclass, field
from typing import Any

from .killswitch import KillSwitchController
from .tls_policy import inspect_ssl_socket


@dataclass(frozen=True)
class GatewayResponse:
    """Structured result of a single gateway request to the upstream TLS service."""

    ok: bool
    state: str
    protocol: str = ""
    cipher_name: str = ""
    cipher_bits: int = 0
    pfs_verified: bool = False
    key_exchange: str = ""
    latency_ms: float = 0.0
    auto_tripped: bool = False
    error: str = ""
    upstream_payload: dict[str, Any] = field(default_factory=dict)


# Hard cap on a single upstream response body. A compromised or malicious
# upstream must not be able to exhaust gateway memory with an unbounded stream.
MAX_RESPONSE_BYTES = 1_048_576  # 1 MiB


class TlsGatewayClient:
    """Routes live HTTPS requests through KillSwitchController's hot-swappable SSLContext."""

    def __init__(
        self,
        controller: KillSwitchController,
        upstream_host: str,
        upstream_port: int,
        server_hostname: str = "localhost",
        timeout: float = 3.0,
    ) -> None:
        self.controller = controller
        self.upstream_host = upstream_host
        self.upstream_port = upstream_port
        self.server_hostname = server_hostname
        self.timeout = timeout

    def send_request(self, path: str = "/api/data") -> GatewayResponse:
        # Always check for external OpenFeature / flag-file changes before opening a socket.
        self.controller.sync_from_flags()
        ssl_ctx = self.controller.ssl_manager.get_context()
        target = f"{self.server_hostname}:{self.upstream_port}"
        start = time.perf_counter()

        try:
            with socket.create_connection((self.upstream_host, self.upstream_port), timeout=self.timeout) as raw_sock:
                with ssl_ctx.wrap_socket(raw_sock, server_hostname=self.server_hostname) as tls_sock:
                    telemetry = inspect_ssl_socket(tls_sock)
                    req = (
                        f"GET {path} HTTP/1.1\r\n"
                        f"Host: {self.server_hostname}\r\n"
                        f"Connection: close\r\n\r\n"
                    ).encode("ascii")
                    tls_sock.sendall(req)

                    chunks: list[bytes] = []
                    total_bytes = 0
                    while True:
                        chunk = tls_sock.recv(4096)
                        if not chunk:
                            break
                        chunks.append(chunk)
                        total_bytes += len(chunk)
                        if total_bytes > MAX_RESPONSE_BYTES:
                            raise ValueError(
                                f"Upstream response exceeded maximum allowed size "
                                f"({MAX_RESPONSE_BYTES} bytes); aborting connection."
                            )
                    raw_resp = b"".join(chunks).decode("utf-8", errors="replace")
                    _, _, body = raw_resp.partition("\r\n\r\n")
                    payload = json.loads(body) if body.strip() else {}

            latency_ms = round((time.perf_counter() - start) * 1000.0, 2)
            self.controller.record_handshake_success(telemetry, target)
            return GatewayResponse(
                ok=True,
                state=self.controller.state.value,
                protocol=telemetry.protocol,
                cipher_name=telemetry.cipher_name,
                cipher_bits=telemetry.cipher_bits,
                pfs_verified=telemetry.pfs_verified,
                key_exchange=telemetry.key_exchange,
                latency_ms=latency_ms,
                upstream_payload=payload,
            )
        except (ssl.SSLError, OSError, ValueError, json.JSONDecodeError) as exc:
            latency_ms = round((time.perf_counter() - start) * 1000.0, 2)
            auto_tripped = self.controller.record_handshake_failure(exc, target)
            return GatewayResponse(
                ok=False,
                state=self.controller.state.value,
                latency_ms=latency_ms,
                auto_tripped=auto_tripped,
                error=str(exc),
            )
