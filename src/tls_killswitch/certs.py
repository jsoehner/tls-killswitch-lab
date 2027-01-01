"""Ephemeral local PKI generator for real-wire TLS 1.3 / TLS 1.2 PFS verification.

Generates an in-session Root CA and leaf server certificate (CN=localhost, SANs:
DNS:localhost, IP:127.0.0.1) under a gitignored runtime directory. No private keys
are committed to the repository, and the Root CA private key is discarded immediately
after signing the leaf certificate.

Algorithm policy aligns with okf:vaultpki_pqc_mldsa_and_rsa_fallback_architecture:
ECDSA P-384 (secp384r1) is preferred with optional RSA-4096 fallback.
"""

from __future__ import annotations

import datetime as dt
import hmac
import ipaddress
import os
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

try:  # Older cryptography versions may lack UnsupportedAlgorithm at this path.
    from cryptography.exceptions import UnsupportedAlgorithm
except ImportError:  # pragma: no cover
    UnsupportedAlgorithm = ValueError  # type: ignore[misc, assignment]


@dataclass(frozen=True)
class PkiBundle:
    """Paths and cryptographic metadata for an ephemeral local TLS certificate bundle."""

    ca_cert: Path
    server_cert: Path
    server_key: Path
    key_algorithm: str
    signature_algorithm: str


def _generate_key(key_algorithm: str):
    if key_algorithm == "ecdsa-p384":
        return ec.generate_private_key(ec.SECP384R1())
    if key_algorithm == "rsa-4096":
        return rsa.generate_private_key(public_exponent=65537, key_size=4096)
    raise ValueError(f"Unsupported key_algorithm '{key_algorithm}'. Choose 'ecdsa-p384' or 'rsa-4096'.")


def _key_is_valid_bundle(cert_dir: Path) -> bool:
    return all((cert_dir / name).is_file() for name in ("ca.crt", "server.crt", "server.key"))


def _bundle_is_crypto_consistent(cert_dir: Path) -> bool:
    """Verify a persisted bundle before reuse: CA actually signed the leaf, and
    the private key matches the certificate's public key.

    Without this check, a swapped or tampered bundle inside a writable runtime
    cert directory would be silently trusted by the gateway and upstream.
    """
    try:
        ca_cert = x509.load_pem_x509_certificate((cert_dir / "ca.crt").read_bytes())
        server_cert = x509.load_pem_x509_certificate((cert_dir / "server.crt").read_bytes())
        server_key = serialization.load_pem_private_key(
            (cert_dir / "server.key").read_bytes(), password=None
        )
    except (OSError, ValueError, TypeError, UnsupportedAlgorithm):
        return False

    # 1) The leaf certificate must be signed by the persisted Root CA.
    try:
        server_cert.verify_directly_issued_by(ca_cert)
    except Exception:
        return False

    # 2) The private key must correspond to the certificate's public key.
    try:
        cert_pub_pem = server_cert.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        key_pub_pem = server_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    except (TypeError, UnsupportedAlgorithm, ValueError):
        return False
    return hmac.compare_digest(cert_pub_pem, key_pub_pem)


def ensure_ephemeral_pki(
    cert_dir: Path,
    key_algorithm: str = "ecdsa-p384",
    validity_days: int = 7,
    force_regenerate: bool = False,
) -> PkiBundle:
    """Ensure a valid local Root CA + localhost leaf certificate bundle exists."""
    cert_dir = Path(cert_dir)
    cert_dir.mkdir(parents=True, exist_ok=True)

    ca_cert_path = cert_dir / "ca.crt"
    server_cert_path = cert_dir / "server.crt"
    server_key_path = cert_dir / "server.key"

    if not force_regenerate and _key_is_valid_bundle(cert_dir) and _bundle_is_crypto_consistent(cert_dir):
        existing_cert = x509.load_pem_x509_certificate(server_cert_path.read_bytes())
        now = dt.datetime.now(dt.timezone.utc)
        if existing_cert.not_valid_after_utc > now + dt.timedelta(hours=1):
            sig_oid_name = existing_cert.signature_algorithm_oid._name
            return PkiBundle(
                ca_cert=ca_cert_path,
                server_cert=server_cert_path,
                server_key=server_key_path,
                key_algorithm=key_algorithm,
                signature_algorithm=sig_oid_name,
            )

    now = dt.datetime.now(dt.timezone.utc)
    not_before = now - dt.timedelta(minutes=5)
    not_after = now + dt.timedelta(days=validity_days)

    ca_key = _generate_key(key_algorithm)
    ca_subject = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "TLS KillSwitch Lab"),
            x509.NameAttribute(NameOID.COMMON_NAME, "TLS KillSwitch Lab Root CA"),
        ]
    )
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_subject)
        .issuer_name(ca_subject)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(ca_key, hashes.SHA384())
    )

    server_key = _generate_key(key_algorithm)
    server_subject = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "TLS KillSwitch Lab"),
            x509.NameAttribute(NameOID.COMMON_NAME, "localhost"),
        ]
    )
    server_cert = (
        x509.CertificateBuilder()
        .subject_name(server_subject)
        .issuer_name(ca_subject)
        .public_key(server_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=isinstance(server_key, rsa.RSAPrivateKey),
                data_encipherment=False,
                key_agreement=isinstance(server_key, ec.EllipticCurvePrivateKey),
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName("localhost"),
                    x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
                ]
            ),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(ca_key, hashes.SHA384())
    )

    ca_cert_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    server_cert_path.write_bytes(server_cert.public_bytes(serialization.Encoding.PEM))

    key_bytes = server_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    fd = os.open(server_key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(key_bytes)

    return PkiBundle(
        ca_cert=ca_cert_path,
        server_cert=server_cert_path,
        server_key=server_key_path,
        key_algorithm=key_algorithm,
        signature_algorithm=server_cert.signature_algorithm_oid._name,
    )
