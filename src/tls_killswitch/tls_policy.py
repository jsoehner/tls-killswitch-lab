"""Hardened TLS transport profiles, downgrade guardrails, and atomic SSLContext hot-swap."""

from __future__ import annotations

import ssl
import threading
import time
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Optional

# Explicit TLS 1.2 PFS-only AEAD allowlist (never use '!RSA' in OpenSSL, which breaks ECDHE-RSA-*).
TLS12_PFS_AEAD_CIPHERS = (
    "ECDHE-ECDSA-AES256-GCM-SHA384:"
    "ECDHE-RSA-AES256-GCM-SHA384:"
    "ECDHE-ECDSA-CHACHA20-POLY1305:"
    "ECDHE-RSA-CHACHA20-POLY1305:"
    "ECDHE-ECDSA-AES128-GCM-SHA256:"
    "ECDHE-RSA-AES128-GCM-SHA256"
)

_FORBIDDEN_CIPHER_TOKENS = (
    "NULL",
    "EXPORT",
    "ANON",
    "ADH",
    "AECDH",
    "RC4",
    "3DES",
    "DES",
    "MD5",
    "CBC",
    "KRSA",
    "KDH",
    "KECDH",
)


class TlsProfile(str, Enum):
    """Authorized runtime transport security profiles."""

    TLS_1_3_STRICT = "TLS_1_3_STRICT"
    TLS_1_2_PFS_FALLBACK = "TLS_1_2_PFS_FALLBACK"


class SecurityPolicyViolation(ValueError):
    """Raised when a requested TLS policy violates the minimum security floor."""


@dataclass(frozen=True)
class ConnectionTelemetry:
    """Wire-level TLS telemetry extracted from a live negotiated SSLSocket."""

    protocol: str
    cipher_name: str
    cipher_protocol: str
    cipher_bits: int
    pfs_verified: bool
    key_exchange: str


def _validate_cipher_allowlist(ciphers: str) -> None:
    entries = [part.strip() for part in ciphers.split(":") if part.strip()]
    if not entries:
        raise SecurityPolicyViolation("TLS 1.2 cipher allowlist cannot be empty.")

    for cipher in entries:
        upper = cipher.upper()
        if any(bad in upper for bad in _FORBIDDEN_CIPHER_TOKENS):
            raise SecurityPolicyViolation(
                f"Forbidden weak/non-PFS cipher token detected in '{cipher}'."
            )
        if upper.startswith(("RSA-", "RSA_", "DH-", "ECDH-")) or upper in ("RSA", "AES256-GCM-SHA384", "AES128-GCM-SHA256"):
            raise SecurityPolicyViolation(
                f"Non-PFS static key exchange cipher '{cipher}' is strictly prohibited."
            )
        if upper.endswith("-SHA") or upper.endswith("-SHA1"):
            raise SecurityPolicyViolation(
                f"Deprecated SHA-1 MAC cipher '{cipher}' is strictly prohibited."
            )
        if not upper.startswith(("ECDHE-", "DHE-")):
            raise SecurityPolicyViolation(
                f"TLS 1.2 fallback cipher '{cipher}' must use ephemeral key exchange (ECDHE- or DHE-)."
            )
        if not any(aead in upper for aead in ("GCM", "POLY1305", "CCM")):
            raise SecurityPolicyViolation(
                f"TLS 1.2 fallback cipher '{cipher}' must use an AEAD construction (GCM/POLY1305/CCM)."
            )


def validate_transport_policy(
    min_version: ssl.TLSVersion,
    max_version: ssl.TLSVersion,
    ciphers: Optional[str] = None,
) -> None:
    """Validate that a TLS configuration meets the non-negotiable security floor.

    Rules enforced:
    1. Minimum version MUST be >= TLSv1.2 (TLS 1.0, TLS 1.1, and SSLv3 are forbidden).
    2. Maximum version MUST be >= minimum version.
    3. Any TLS 1.2 configuration MUST declare an explicit PFS-only AEAD cipher allowlist.
    """
    if min_version < ssl.TLSVersion.TLSv1_2:
        raise SecurityPolicyViolation(
            f"Protocol downgrade blocked: minimum_version={min_version.name} is below TLSv1_2 floor."
        )
    if max_version < min_version:
        raise SecurityPolicyViolation(
            f"Invalid TLS bounds: maximum_version={max_version.name} < minimum_version={min_version.name}."
        )
    if min_version == ssl.TLSVersion.TLSv1_2:
        if not ciphers:
            raise SecurityPolicyViolation(
                "TLS 1.2 fallback requires an explicit PFS-only AEAD cipher allowlist."
            )
        _validate_cipher_allowlist(ciphers)


def build_client_context(profile: TlsProfile, ca_cert: Path) -> ssl.SSLContext:
    """Build a hardened, verified client SSLContext for the requested profile."""
    ca_path = Path(ca_cert)
    if not ca_path.is_file():
        raise FileNotFoundError(f"CA certificate not found: {ca_path}")

    if profile == TlsProfile.TLS_1_3_STRICT:
        min_ver = ssl.TLSVersion.TLSv1_3
        max_ver = ssl.TLSVersion.TLSv1_3
        ciphers = None
    elif profile == TlsProfile.TLS_1_2_PFS_FALLBACK:
        # Cap maximum_version to TLSv1_2 so broken TLS 1.3 middleboxes/upstreams never receive a TLS 1.3 ClientHello.
        min_ver = ssl.TLSVersion.TLSv1_2
        max_ver = ssl.TLSVersion.TLSv1_2
        ciphers = TLS12_PFS_AEAD_CIPHERS
    else:
        raise SecurityPolicyViolation(f"Unknown TLS profile: {profile!r}")

    validate_transport_policy(min_ver, max_ver, ciphers)

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(cafile=str(ca_path))
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = True
    ctx.minimum_version = min_ver
    ctx.maximum_version = max_ver
    if ciphers:
        ctx.set_ciphers(ciphers)
    return ctx


def build_server_context(
    cert_file: Path,
    key_file: Path,
    allow_tls13: bool = True,
    ciphers: Optional[str] = TLS12_PFS_AEAD_CIPHERS,
) -> ssl.SSLContext:
    """Build a server SSLContext with TLS 1.3 enabled or pinned to TLS 1.2 PFS-only."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3 if allow_tls13 else ssl.TLSVersion.TLSv1_2
    if ciphers:
        ctx.set_ciphers(ciphers)
    return ctx


def inspect_ssl_socket(sock: ssl.SSLSocket) -> ConnectionTelemetry:
    """Extract negotiated TLS protocol, cipher suite, and PFS proof from an open SSLSocket."""
    protocol = sock.version() or "UNKNOWN"
    cipher_tuple = sock.cipher()
    if cipher_tuple is None:
        return ConnectionTelemetry(
            protocol=protocol,
            cipher_name="UNKNOWN",
            cipher_protocol="UNKNOWN",
            cipher_bits=0,
            pfs_verified=False,
            key_exchange="UNKNOWN",
        )

    cipher_name, cipher_proto, cipher_bits = cipher_tuple
    if protocol == "TLSv1.3":
        pfs_verified = True
        key_exchange = "TLSv1.3 Ephemeral (ECDHE/Hybrid)"
    elif cipher_name.startswith("ECDHE-"):
        pfs_verified = True
        key_exchange = "ECDHE (PFS)"
    elif cipher_name.startswith("DHE-"):
        pfs_verified = True
        key_exchange = "DHE (PFS)"
    else:
        pfs_verified = False
        key_exchange = "STATIC / NON-PFS"

    return ConnectionTelemetry(
        protocol=protocol,
        cipher_name=cipher_name,
        cipher_protocol=cipher_proto,
        cipher_bits=int(cipher_bits),
        pfs_verified=pfs_verified,
        key_exchange=key_exchange,
    )


class DynamicSslContextManager:
    """Thread-safe container enabling atomic, zero-restart SSLContext hot-swaps."""

    def __init__(self, initial_profile: TlsProfile, ca_cert: Path) -> None:
        self._lock = threading.RLock()
        self._ca_cert = Path(ca_cert)
        self._profile = initial_profile
        self._context = build_client_context(initial_profile, self._ca_cert)
        self._generation = 1
        self._last_swap_epoch = time.time()

    @property
    def ca_cert(self) -> Path:
        return self._ca_cert

    def get_context(self) -> ssl.SSLContext:
        with self._lock:
            return self._context

    def get_profile(self) -> TlsProfile:
        with self._lock:
            return self._profile

    def get_metadata(self) -> dict[str, object]:
        with self._lock:
            return {
                "profile": self._profile.value,
                "generation": self._generation,
                "minimum_version": self._context.minimum_version.name,
                "maximum_version": self._context.maximum_version.name,
                "ciphers": TLS12_PFS_AEAD_CIPHERS if self._profile == TlsProfile.TLS_1_2_PFS_FALLBACK else "TLSv1.3-AEAD-DEFAULT",
                "last_swap_epoch": self._last_swap_epoch,
            }

    def swap_profile(self, new_profile: TlsProfile) -> tuple[TlsProfile, int]:
        """Build a fresh validated SSLContext and swap it atomically.

        Existing in-flight sockets keep holding references to the previous context
        until they close cleanly; new connections immediately pick up the new context.
        """
        new_context = build_client_context(new_profile, self._ca_cert)
        with self._lock:
            previous = self._profile
            self._context = new_context
            self._profile = new_profile
            self._generation += 1
            self._last_swap_epoch = time.time()
            return previous, self._generation
