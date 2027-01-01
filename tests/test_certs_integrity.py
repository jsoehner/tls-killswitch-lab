"""Regression tests for ephemeral PKI bundle integrity verification."""

from __future__ import annotations

from pathlib import Path

import datetime as dt

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from tls_killswitch.certs import ensure_ephemeral_pki


def _other_key_pem() -> bytes:
    return ec.generate_private_key(ec.SECP384R1()).private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def test_consistent_bundle_is_reused_without_regeneration(tmp_path: Path) -> None:
    cert_dir = tmp_path / "certs"
    bundle1 = ensure_ephemeral_pki(cert_dir)
    original_key = (cert_dir / "server.key").read_bytes()

    bundle2 = ensure_ephemeral_pki(cert_dir)
    assert bundle2.ca_cert == bundle1.ca_cert
    assert (cert_dir / "server.key").read_bytes() == original_key


def test_swapped_private_key_is_detected_and_regenerated(tmp_path: Path) -> None:
    cert_dir = tmp_path / "certs"
    ensure_ephemeral_pki(cert_dir)
    original_key = (cert_dir / "server.key").read_bytes()

    # Simulate tampering: replace the key with an unrelated valid key.
    (cert_dir / "server.key").write_bytes(_other_key_pem())

    ensure_ephemeral_pki(cert_dir)
    regenerated = (cert_dir / "server.key").read_bytes()
    assert regenerated != original_key

    # The regenerated bundle must be self-consistent and reusable.
    before = (cert_dir / "server.key").read_bytes()
    ensure_ephemeral_pki(cert_dir)
    assert (cert_dir / "server.key").read_bytes() == before


def test_swapped_server_cert_is_detected_and_regenerated(tmp_path: Path) -> None:
    cert_dir = tmp_path / "certs"
    ensure_ephemeral_pki(cert_dir)

    # Simulate tampering: replace the leaf certificate with a self-signed one.
    rogue_key = ec.generate_private_key(ec.SECP384R1())
    name = x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "rogue")])
    rogue_cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(rogue_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(dt.datetime.now(dt.timezone.utc))
        .not_valid_after(dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=7))
        .sign(rogue_key, hashes.SHA256())
    )
    (cert_dir / "server.crt").write_bytes(rogue_cert.public_bytes(serialization.Encoding.PEM))

    ensure_ephemeral_pki(cert_dir)
    restored = x509.load_pem_x509_certificate((cert_dir / "server.crt").read_bytes())
    common_name = restored.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)[0].value
    assert common_name == "localhost"