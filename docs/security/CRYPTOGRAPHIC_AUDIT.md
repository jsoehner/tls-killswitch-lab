## 🛡️ Cryptographic Bill of Materials (CBOM) & PQC Migration Assessment

**Format**: CycloneDX (v1.6) | **First-Party Code Crypto Assets**: 13 | **Total Tracked Crypto Assets**: 15

### 📊 Post-Quantum Migration Scorecard

| Metric | Count | Migration Status |
|---|---|---|
| **Post-Quantum Ready (PQC)** | **0** | 🟢 Quantum-Resistant (NIST FIPS 203/204/205) |
| **Quantum-Vulnerable (Backlog)** | **6** | 🔴 At Risk of 'Harvest Now, Decrypt Later' |
| **Classical Symmetric / Digest** | **9** | 🟡 Classical Security (Requires AES-256 / SHA-256+) |
| **Asymmetric PQC Migration Progress** | **0.0%** | (0 of 6 asymmetric primitives migrated) |

### 🎯 Cryptographic Supply Chain Coverage & Confidence

| Evaluation Layer | Coverage / Status | Audit Confidence Assessment |
|---|---|---|
| **First-Party Code (`src/`, `scripts/`)** | **100% Audited** (13 Crypto Primitive(s) Inventoried) | 🟢 **HIGH** (Direct AST & SAST verified) |
| **Third-Party Supply Chain** | **84.2%** (32 of 38 dependencies cataloged) | 🟢 HIGH (Known profiles assimilated) |
| **Overall Audit Confidence Score** | **84.6%** | 🟢 HIGH (6 unassimilated supply chain dependencies) |

| **System OS Inventory** | **Pending Update** | 🟡 **Warning** (Local OS crypto components not yet inventoried) |

### ✅ Post-Quantum Ready Assets

> ⚠️ **No Post-Quantum Ready assets detected.** Immediate migration planning recommended for asymmetric key exchanges and digital signatures.

### ⚠️ Quantum-Vulnerable Assets & Remediation Plan

| Component / Algorithm | Type / Primitive | Key Length / Curve | Recommended Target | Provenance / Context |
|---|---|---|---|---|
| **`RSA-4096`**<br><sub>RSA-4096</sub> | algorithm / pke | 4096 | **ML-KEM-768 / Kyber (FIPS 203)** | First-Party Code (SAST/AST)<br>`src/tls_killswitch/certs.py` |
| **`EC-secp384r1`**<br><sub>EC-secp384r1</sub> | algorithm / pke | N/A | **ML-KEM (KEM) or ML-DSA (Signatures)** | First-Party Code (SAST/AST)<br>`src/tls_killswitch/certs.py` |
| **`ECDSA-P256`**<br><sub>ECDSA-P256</sub> | algorithm / signature | secp256r1 | **ML-DSA-65 / Dilithium (FIPS 204)** | First-Party Code (SAST/AST)<br>`src/tls_killswitch/tls_policy.py:15`<br><sub><code>"ECDHE-ECDSA-AES256-GCM-SHA384:"</code></sub><br><br>`src/tls_killswitch/tls_policy.py:17`<br><sub><code>"ECDHE-ECDSA-CHACHA20-POLY1305:"</code></sub><br><br>`src/tls_killswitch/tls_policy.py:19`<br><sub><code>"ECDHE-ECDSA-AES128-GCM-SHA256:"</code></sub><br><br>`src/tls_killswitch/killswitch.py:483`<br><sub><code>"ECDHE-ECDSA-RC4-SHA",</code></sub><br><br>`src/tls_killswitch/cli.py:34`<br><sub><code>def run_demo(*, as_json: bool = False, key_algorithm: str = "ecdsa-p384") -> int:</code></sub><br><br>`src/tls_killswitch/cli.py:231`<br><sub><code>choices=["ecdsa-p384", "rsa-4096"],</code></sub><br><br>`src/tls_killswitch/cli.py:232`<br><sub><code>default="ecdsa-p384",</code></sub><br><br>`src/tls_killswitch/cli.py:243`<br><sub><code>p_serve.add_argument("--key-algorithm", choices=["ecdsa-p384", "rsa-4096"], default="ecdsa-p384")</code></sub><br><br>`src/tls_killswitch/certs.py:44`<br><sub><code>if key_algorithm == "ecdsa-p384":</code></sub><br><br>`src/tls_killswitch/certs.py:48`<br><sub><code>raise ValueError(f"Unsupported key_algorithm '{key_algorithm}'. Choose 'ecdsa-p384' or 'rsa-4096'.")</code></sub><br><br>`src/tls_killswitch/certs.py:94`<br><sub><code>key_algorithm: str = "ecdsa-p384",</code></sub> |
| **`RSA-2048`**<br><sub>RSA-2048</sub> | algorithm / signature | 2048 | **ML-KEM-768 / Kyber (FIPS 203)** | First-Party Code (SAST/AST)<br>`src/tls_killswitch/tls_policy.py:16`<br><sub><code>"ECDHE-RSA-AES256-GCM-SHA384:"</code></sub><br><br>`src/tls_killswitch/tls_policy.py:18`<br><sub><code>"ECDHE-RSA-CHACHA20-POLY1305:"</code></sub><br><br>`src/tls_killswitch/tls_policy.py:20`<br><sub><code>"ECDHE-RSA-AES128-GCM-SHA256"</code></sub><br><br>`src/tls_killswitch/tls_policy.py:74`<br><sub><code>if upper.startswith(("RSA-", "RSA_", "DH-", "ECDH-")) or upper in ("RSA", "AES256-GCM-SHA384", "AES128-GCM-SHA256"):</code></sub><br><br>`src/tls_killswitch/killswitch.py:473`<br><sub><code>"AES256-GCM-SHA384:RSA-AES256-GCM-SHA384",</code></sub><br><br>`src/tls_killswitch/killswitch.py:478`<br><sub><code>"ECDHE-RSA-AES256-CBC-SHA384:ECDHE-RSA-AES128-SHA",</code></sub><br><br>`src/tls_killswitch/cli.py:231`<br><sub><code>choices=["ecdsa-p384", "rsa-4096"],</code></sub><br><br>`src/tls_killswitch/cli.py:243`<br><sub><code>p_serve.add_argument("--key-algorithm", choices=["ecdsa-p384", "rsa-4096"], default="ecdsa-p384")</code></sub><br><br>`src/tls_killswitch/certs.py:23`<br><sub><code>from cryptography.hazmat.primitives.asymmetric import ec, rsa</code></sub><br><br>`src/tls_killswitch/certs.py:46`<br><sub><code>if key_algorithm == "rsa-4096":</code></sub><br><br>`src/tls_killswitch/certs.py:47`<br><sub><code>return rsa.generate_private_key(public_exponent=65537, key_size=4096)</code></sub><br><br>`src/tls_killswitch/certs.py:48`<br><sub><code>raise ValueError(f"Unsupported key_algorithm '{key_algorithm}'. Choose 'ecdsa-p384' or 'rsa-4096'.")</code></sub><br><br>`src/tls_killswitch/certs.py:180`<br><sub><code>key_encipherment=isinstance(server_key, rsa.RSAPrivateKey),</code></sub><br><br>`src/tls_killswitch/static/app.js:29`<br><sub><code>problem: "Ad-hoc incident rollbacks often widen TLS settings too far—accidentally allowing TLS 1.0/1.1, Static RSA, CBC,</code></sub><br><br>`src/tls_killswitch/static/app.js:716`<br><sub><code>: "TLS 1.2 fallback is pinned to ECDHE + AEAD only—no TLS 1.0/1.1, Static RSA, CBC, or SHA-1.",</code></sub><br><br>`src/tls_killswitch/static/app.js:900`<br><sub><code>problem: "Under incident pressure, unsafe TLS rollbacks often slip in TLS 1.0/1.1, Static RSA, CBC, SHA-1, or RC4.",</code></sub><br><br>`src/tls_killswitch/static/app.js:1021`<br><sub><code>problem: "A naive rollback or container restart takes minutes and often accidentally allows TLS 1.0/1.1 or Static RSA.",</code></sub><br><br>`src/tls_killswitch/static/app.js:1065`<br><sub><code>problem: "Promoting back early causes flapping outages; rolling back to Static RSA loses Perfect Forward Secrecy.",</code></sub> |
| **`ECDH-X25519`**<br><sub>ECDH-X25519</sub> | algorithm / key-agreement | 25519 | **ML-KEM-768 / Kyber (FIPS 203)** | First-Party Code (SAST/AST)<br>`src/tls_killswitch/tls_policy.py:74`<br><sub><code>if upper.startswith(("RSA-", "RSA_", "DH-", "ECDH-")) or upper in ("RSA", "AES256-GCM-SHA384", "AES128-GCM-SHA256"):</code></sub> |
| **`cryptography (PyCA OpenSSL Asymmetric Primitives (RSA / ECDSA / Ed25519 / X25519))`**<br><sub>RSA-2048 / ECDSA-P256 / Ed25519 / X25519</sub> | signature / signature | 2048 / 256 | **Migrate asymmetric PKI/JWT workflows to OpenSSL 3.5+ ML-KEM (FIPS 203) and ML-DSA (FIPS 204)** | Assimilated Upstream CBOM: PyCA Cryptography / OpenSSL 3.x EVP Reference CBOM<br>`Dependency: cryptography@51.0.1` |

### 🔒 Classical Symmetric & Digest Assets

| Component Name | Primitive | Key Length | Quantum Resistance Assessment | Provenance / Location(s) |
|---|---|---|---|---|
| `private-key@db8c0b1a-37ab-4cea-b35e-2e303aac002d` | unknown | N/A | Review key length for Grover resistance | First-Party Code (SAST/AST)<br>`src/tls_killswitch/certs.py` |
| `private-key@919907f8-ada7-42dd-a04b-ce71d2751f2d` | unknown | N/A | Review key length for Grover resistance | First-Party Code (SAST/AST)<br>`src/tls_killswitch/certs.py` |
| `AES-256-GCM` | block-cipher | 256 | Quantum-Resistant (Grover's proof) | First-Party Code (SAST/AST)<br>`src/tls_killswitch/tls_policy.py:15`<br>`src/tls_killswitch/tls_policy.py:16`<br>`src/tls_killswitch/tls_policy.py:19`<br>`src/tls_killswitch/tls_policy.py:20`<br>`src/tls_killswitch/tls_policy.py:74`<br>`src/tls_killswitch/killswitch.py:473`<br>`src/tls_killswitch/killswitch.py:478` |
| `SHA-384` | hash | 384 | Quantum-Resistant (Grover's proof) | First-Party Code (SAST/AST)<br>`src/tls_killswitch/tls_policy.py:15`<br>`src/tls_killswitch/tls_policy.py:16`<br>`src/tls_killswitch/tls_policy.py:74`<br>`src/tls_killswitch/killswitch.py:473`<br>`src/tls_killswitch/killswitch.py:478`<br>`src/tls_killswitch/certs.py:157`<br>`src/tls_killswitch/certs.py:207` |
| `ChaCha20-Poly1305` | stream-cipher | 256 | Quantum-Resistant (Grover's proof) | First-Party Code (SAST/AST)<br>`src/tls_killswitch/tls_policy.py:17`<br>`src/tls_killswitch/tls_policy.py:18` |
| `SHA-256` | hash | 256 | Quantum-Resistant (Grover's proof) | First-Party Code (SAST/AST)<br>`src/tls_killswitch/tls_policy.py:19`<br>`src/tls_killswitch/tls_policy.py:20`<br>`src/tls_killswitch/tls_policy.py:74`<br>`src/tls_killswitch/killswitch.py:656`<br>`src/tls_killswitch/cli.py:271`<br>`src/tls_killswitch/audit_log.py:1`<br>`src/tls_killswitch/audit_log.py:19`<br>`src/tls_killswitch/audit_log.py:53`<br>`src/tls_killswitch/audit_log.py:108`<br>`src/tls_killswitch/audit_log.py:158`<br>`src/tls_killswitch/audit_log.py:199`<br>`src/tls_killswitch/static/app.js:54`<br>`src/tls_killswitch/static/app.js:55`<br>`src/tls_killswitch/static/app.js:57`<br>`src/tls_killswitch/static/app.js:809`<br>`src/tls_killswitch/static/app.js:862`<br>`src/tls_killswitch/static/app.js:1131`<br>`src/tls_killswitch/static/app.js:1139` |
| `TLS-1.3` | protocol | v1.3 | TLS 1.3 Transport (Enable hybrid X25519MLKEM768 via OpenSSL 3.5+) | First-Party Code (SAST/AST)<br>`src/tls_killswitch/tls_policy.py:127`<br>`src/tls_killswitch/tls_policy.py:128`<br>`src/tls_killswitch/tls_policy.py:140`<br>`src/tls_killswitch/tls_policy.py:158`<br>`src/tls_killswitch/tls_policy.py:161` |
| `HMAC-SHA256` | mac | 256 | Quantum-Resistant (Grover's proof) | First-Party Code (SAST/AST)<br>`src/tls_killswitch/certs.py:89`<br>`src/tls_killswitch/control_server.py:127` |
| `cryptography (PyCA OpenSSL EVP Symmetric & AEAD Suite (AES-256-GCM / ChaCha20-Poly1305 / Fernet))` | block-cipher | 256 | Quantum-Resistant (Grover's proof) | Assimilated Upstream CBOM: PyCA Cryptography / OpenSSL 3.x EVP Reference CBOM<br>`Dependency: cryptography@51.0.1` |

### ⚠️ Unassimilated Third-Party Binaries & Cryptographic Blind Spots

> ℹ️ *The following third-party dependencies do not have verified upstream CBOM attestations in the catalog. They lower the audit confidence score until explicit CBOMs or attestations are published.* 

| Dependency Name | Version | Package URL (purl) | Status |
|---|---|---|---|
| `exceptiongroup` | 1 | `pkg:pypi/exceptiongroup@1` | 🟡 Unassimilated (No upstream CBOM) |
| `iniconfig` | 2.3.1 | `pkg:pypi/iniconfig@2.3.1` | 🟡 Unassimilated (No upstream CBOM) |
| `openfeature-sdk` | 0.11.0 | `pkg:pypi/openfeature-sdk@0.11.0` | 🟡 Unassimilated (No upstream CBOM) |
| `pluggy` | 1.7.0 | `pkg:pypi/pluggy@1.7.0` | 🟡 Unassimilated (No upstream CBOM) |
| `pytest` | 9.2.0 | `pkg:pypi/pytest@9.2.0` | 🟡 Unassimilated (No upstream CBOM) |
| `tomli` | 2 | `pkg:pypi/tomli@2` | 🟡 Unassimilated (No upstream CBOM) |
