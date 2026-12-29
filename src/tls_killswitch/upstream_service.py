"""Multi-threaded local TLS upstream service with live fault-injection modes."""

from __future__ import annotations

import json
import socket
import socketserver
import ssl
import threading
from enum import Enum
from pathlib import Path

from .tls_policy import TLS12_PFS_AEAD_CIPHERS, build_server_context, inspect_ssl_socket


class UpstreamMode(str, Enum):
    """Simulated upstream TLS dependency health modes."""

    TLS13_HEALTHY = "tls13_healthy"
    TLS13_BROKEN = "tls13_broken"


class _UpstreamHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        server: _UpstreamServer = self.server  # type: ignore[assignment]
        ssl_ctx = server.get_ssl_context()
        mode = server.get_mode()

        try:
            with ssl_ctx.wrap_socket(self.request, server_side=True) as tls_sock:
                telemetry = inspect_ssl_socket(tls_sock)
                raw = tls_sock.recv(4096)
                if not raw:
                    return
                first_line = raw.decode("utf-8", errors="replace").splitlines()[0]
                parts = first_line.split()
                path = parts[1] if len(parts) >= 2 else "/"

                if path not in ("/health", "/api/data", "/"):
                    status = "404 Not Found"
                    body_dict = {"status": "not_found", "path": path}
                else:
                    status = "200 OK"
                    body_dict = {
                        "status": "ok",
                        "service": "simulated-upstream-api",
                        "path": path,
                        "upstream_mode": mode.value,
                        "server_negotiated_protocol": telemetry.protocol,
                        "server_cipher": telemetry.cipher_name,
                        "server_cipher_bits": telemetry.cipher_bits,
                        "server_pfs_verified": telemetry.pfs_verified,
                    }

                body = json.dumps(body_dict).encode("utf-8")
                headers = (
                    f"HTTP/1.1 {status}\r\n"
                    f"Content-Type: application/json\r\n"
                    f"Content-Length: {len(body)}\r\n"
                    f"Content-Security-Policy: default-src 'none'\r\n"
                    f"Strict-Transport-Security: max-age=31536000; includeSubDomains\r\n"
                    f"X-Content-Type-Options: nosniff\r\n"
                    f"X-Frame-Options: DENY\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii")
                tls_sock.sendall(headers + body)
        except (ssl.SSLError, OSError):
            # Expected when a TLS 1.3-strict client connects while upstream is in tls13_broken mode.
            return


class _UpstreamServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address: tuple[str, int], cert_file: Path, key_file: Path) -> None:
        self._lock = threading.RLock()
        self._cert_file = Path(cert_file)
        self._key_file = Path(key_file)
        self._mode = UpstreamMode.TLS13_HEALTHY
        self._ctx_healthy = build_server_context(
            self._cert_file, self._key_file, allow_tls13=True, ciphers=TLS12_PFS_AEAD_CIPHERS
        )
        self._ctx_broken = build_server_context(
            self._cert_file, self._key_file, allow_tls13=False, ciphers=TLS12_PFS_AEAD_CIPHERS
        )
        super().__init__(server_address, _UpstreamHandler)

    def get_mode(self) -> UpstreamMode:
        with self._lock:
            return self._mode

    def set_mode(self, mode: UpstreamMode) -> UpstreamMode:
        with self._lock:
            self._mode = mode
            return self._mode

    def get_ssl_context(self) -> ssl.SSLContext:
        with self._lock:
            return self._ctx_healthy if self._mode == UpstreamMode.TLS13_HEALTHY else self._ctx_broken


class SimulatedUpstreamService:
    """Lifecycle wrapper running the fault-injectable TLS upstream server in a background thread."""

    def __init__(
        self,
        *,
        cert_file: Path,
        key_file: Path,
        host: str = "127.0.0.1",
        port: int = 0,
    ) -> None:
        self._server = _UpstreamServer((host, port), cert_file, key_file)
        self.host = host
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def mode(self) -> UpstreamMode:
        return self._server.get_mode()

    def set_mode(self, mode: UpstreamMode) -> UpstreamMode:
        return self._server.set_mode(mode)

    def start(self) -> "SimulatedUpstreamService":
        self._thread.start()
        return self

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=3.0)

    def __enter__(self) -> "SimulatedUpstreamService":
        return self.start()

    def __exit__(self, exc_type, exc, tb) -> None:
        self.stop()
