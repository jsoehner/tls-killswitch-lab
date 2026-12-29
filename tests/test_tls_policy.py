"""Unit tests for hardened TLS profiles, downgrade guardrails, and atomic SSLContext hot-swap."""

from __future__ import annotations

import ssl
from pathlib import Path

import pytest

from tls_killswitch.certs import ensure_ephemeral_pki
from tls_killswitch.tls_policy import (
    TLS12_PFS_AEAD_CIPHERS,
    DynamicSslContextManager,
    SecurityPolicyViolation,
    TlsProfile,
    build_client_context,
    validate_transport_policy,
)


def test_tls13_strict_context_pins_version(tmp_path: Path) -> None:
    pki = ensure_ephemeral_pki(tmp_path / "certs")
    ctx = build_client_context(TlsProfile.TLS_1_3_STRICT, pki.ca_cert)
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_3
    assert ctx.maximum_version == ssl.TLSVersion.TLSv1_3
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.check_hostname is True


def test_tls12_pfs_context_caps_max_version_and_uses_ecdhe_aead(tmp_path: Path) -> None:
    pki = ensure_ephemeral_pki(tmp_path / "certs")
    ctx = build_client_context(TlsProfile.TLS_1_2_PFS_FALLBACK, pki.ca_cert)
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_2
    assert ctx.maximum_version == ssl.TLSVersion.TLSv1_2
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.check_hostname is True
    for suite in TLS12_PFS_AEAD_CIPHERS.split(":"):
        assert suite.startswith("ECDHE-")
        assert ("GCM" in suite) or ("POLY1305" in suite)


@pytest.mark.parametrize("bad_min", [ssl.TLSVersion.TLSv1_1, ssl.TLSVersion.TLSv1, ssl.TLSVersion.SSLv3])
def test_blocks_legacy_protocol_downgrade(bad_min: ssl.TLSVersion) -> None:
    with pytest.raises(SecurityPolicyViolation, match="below TLSv1_2 floor"):
        validate_transport_policy(bad_min, ssl.TLSVersion.TLSv1_2, TLS12_PFS_AEAD_CIPHERS)


@pytest.mark.parametrize(
    "bad_cipher",
    [
        "AES256-GCM-SHA384",
        "RSA-AES256-GCM-SHA384",
        "ECDHE-RSA-AES256-CBC-SHA384",
        "ECDHE-RSA-AES128-SHA",
        "ADH-AES256-GCM-SHA384",
        "ECDHE-ECDSA-RC4-SHA",
        "kRSA",
        "",
    ],
)
def test_blocks_non_pfs_and_weak_ciphers(bad_cipher: str) -> None:
    with pytest.raises(SecurityPolicyViolation):
        validate_transport_policy(ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_2, bad_cipher)


def test_atomic_sslcontext_hot_swap(tmp_path: Path) -> None:
    pki = ensure_ephemeral_pki(tmp_path / "certs")
    manager = DynamicSslContextManager(TlsProfile.TLS_1_3_STRICT, pki.ca_cert)
    ctx_v1 = manager.get_context()
    assert manager.get_profile() == TlsProfile.TLS_1_3_STRICT

    prev, gen = manager.swap_profile(TlsProfile.TLS_1_2_PFS_FALLBACK)
    ctx_v2 = manager.get_context()

    assert prev == TlsProfile.TLS_1_3_STRICT
    assert gen == 2
    assert manager.get_profile() == TlsProfile.TLS_1_2_PFS_FALLBACK
    assert ctx_v1 is not ctx_v2
    assert ctx_v1.minimum_version == ssl.TLSVersion.TLSv1_3
    assert ctx_v2.maximum_version == ssl.TLSVersion.TLSv1_2
