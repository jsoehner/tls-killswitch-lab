## 🛡️ Cryptographic Bill of Materials (CBOM) & PQC Migration Assessment

**Format**: CycloneDX (v1.6) | **First-Party Code Crypto Assets**: 9 | **Total Tracked Crypto Assets**: 9

### 📊 Post-Quantum Migration Scorecard

| Metric | Count | Migration Status |
|---|---|---|
| **Post-Quantum Ready (PQC)** | **0** | 🟢 Quantum-Resistant (NIST FIPS 203/204/205) |
| **Quantum-Vulnerable (Backlog)** | **3** | 🔴 At Risk of 'Harvest Now, Decrypt Later' |
| **Classical Symmetric / Digest** | **6** | 🟡 Classical Security (Requires AES-256 / SHA-256+) |
| **Asymmetric PQC Migration Progress** | **0.0%** | (0 of 3 asymmetric primitives migrated) |

### 🎯 Cryptographic Supply Chain Coverage & Confidence

| Evaluation Layer | Coverage / Status | Audit Confidence Assessment |
|---|---|---|
| **First-Party Code (`src/`, `scripts/`)** | **100% Audited** (9 Crypto Primitive(s) Inventoried) | 🟢 **HIGH** (Direct AST & SAST verified) |
| **Third-Party Supply Chain** | **No external dependencies in SBOM** | 🟢 **HIGH** (Self-contained scope) |

| **System OS Inventory** | **Pending Update** | 🟡 **Warning** (Local OS crypto components not yet inventoried) |

### ✅ Post-Quantum Ready Assets

> ⚠️ **No Post-Quantum Ready assets detected.** Immediate migration planning recommended for asymmetric key exchanges and digital signatures.

### ⚠️ Quantum-Vulnerable Assets & Remediation Plan

| Component / Algorithm | Type / Primitive | Key Length / Curve | Recommended Target | Provenance / Context |
|---|---|---|---|---|
| **`RSA-2048`**<br><sub>RSA-2048</sub> | algorithm / signature | 2048 | **ML-KEM-768 / Kyber (FIPS 203)** | First-Party Code (SAST/AST)<br>`src/tls_killswitch/certs.py:22`<br><sub><code>from cryptography.hazmat.primitives.asymmetric import ec, rsa</code></sub><br><br>`src/tls_killswitch/certs.py:40`<br><sub><code>if key_algorithm == "rsa-4096":</code></sub><br><br>`src/tls_killswitch/certs.py:41`<br><sub><code>return rsa.generate_private_key(public_exponent=65537, key_size=4096)</code></sub><br><br>`src/tls_killswitch/certs.py:42`<br><sub><code>raise ValueError(f"Unsupported key_algorithm '{key_algorithm}'. Choose 'ecdsa-p384' or 'rsa-4096'.")</code></sub><br><br>`src/tls_killswitch/certs.py:137`<br><sub><code>key_encipherment=isinstance(server_key, rsa.RSAPrivateKey),</code></sub><br><br>`src/tls_killswitch/tls_policy.py:16`<br><sub><code>"ECDHE-RSA-AES256-GCM-SHA384:"</code></sub><br><br>`src/tls_killswitch/tls_policy.py:18`<br><sub><code>"ECDHE-RSA-CHACHA20-POLY1305:"</code></sub><br><br>`src/tls_killswitch/tls_policy.py:20`<br><sub><code>"ECDHE-RSA-AES128-GCM-SHA256"</code></sub><br><br>`src/tls_killswitch/tls_policy.py:74`<br><sub><code>if upper.startswith(("RSA-", "RSA_", "DH-", "ECDH-")) or upper in ("RSA", "AES256-GCM-SHA384", "AES128-GCM-SHA256"):</code></sub><br><br>`src/tls_killswitch/cli.py:201`<br><sub><code>choices=["ecdsa-p384", "rsa-4096"],</code></sub><br><br>`src/tls_killswitch/cli.py:213`<br><sub><code>p_serve.add_argument("--key-algorithm", choices=["ecdsa-p384", "rsa-4096"], default="ecdsa-p384")</code></sub> |
| **`ECDSA-P256`**<br><sub>ECDSA-P256</sub> | algorithm / signature | secp256r1 | **ML-DSA-65 / Dilithium (FIPS 204)** | First-Party Code (SAST/AST)<br>`src/tls_killswitch/certs.py:38`<br><sub><code>if key_algorithm == "ecdsa-p384":</code></sub><br><br>`src/tls_killswitch/certs.py:42`<br><sub><code>raise ValueError(f"Unsupported key_algorithm '{key_algorithm}'. Choose 'ecdsa-p384' or 'rsa-4096'.")</code></sub><br><br>`src/tls_killswitch/certs.py:51`<br><sub><code>key_algorithm: str = "ecdsa-p384",</code></sub><br><br>`src/tls_killswitch/tls_policy.py:15`<br><sub><code>"ECDHE-ECDSA-AES256-GCM-SHA384:"</code></sub><br><br>`src/tls_killswitch/tls_policy.py:17`<br><sub><code>"ECDHE-ECDSA-CHACHA20-POLY1305:"</code></sub><br><br>`src/tls_killswitch/tls_policy.py:19`<br><sub><code>"ECDHE-ECDSA-AES128-GCM-SHA256:"</code></sub><br><br>`src/tls_killswitch/cli.py:31`<br><sub><code>def run_demo(*, as_json: bool = False, key_algorithm: str = "ecdsa-p384") -> int:</code></sub><br><br>`src/tls_killswitch/cli.py:201`<br><sub><code>choices=["ecdsa-p384", "rsa-4096"],</code></sub><br><br>`src/tls_killswitch/cli.py:202`<br><sub><code>default="ecdsa-p384",</code></sub><br><br>`src/tls_killswitch/cli.py:213`<br><sub><code>p_serve.add_argument("--key-algorithm", choices=["ecdsa-p384", "rsa-4096"], default="ecdsa-p384")</code></sub> |
| **`ECDH-X25519`**<br><sub>ECDH-X25519</sub> | algorithm / key-agreement | 25519 | **ML-KEM-768 / Kyber (FIPS 203)** | First-Party Code (SAST/AST)<br>`src/tls_killswitch/tls_policy.py:74`<br><sub><code>if upper.startswith(("RSA-", "RSA_", "DH-", "ECDH-")) or upper in ("RSA", "AES256-GCM-SHA384", "AES128-GCM-SHA256"):</code></sub> |

### 🔒 Classical Symmetric & Digest Assets

| Component Name | Primitive | Key Length | Quantum Resistance Assessment | Provenance / Location(s) |
|---|---|---|---|---|
| `SHA-384` | hash | 384 | Quantum-Resistant (Grover's proof) | First-Party Code (SAST/AST)<br>`src/tls_killswitch/certs.py:114`<br>`src/tls_killswitch/certs.py:164`<br>`src/tls_killswitch/tls_policy.py:15`<br>`src/tls_killswitch/tls_policy.py:16`<br>`src/tls_killswitch/tls_policy.py:74` |
| `AES-256-GCM` | block-cipher | 256 | Quantum-Resistant (Grover's proof) | First-Party Code (SAST/AST)<br>`src/tls_killswitch/tls_policy.py:15`<br>`src/tls_killswitch/tls_policy.py:16`<br>`src/tls_killswitch/tls_policy.py:19`<br>`src/tls_killswitch/tls_policy.py:20`<br>`src/tls_killswitch/tls_policy.py:74` |
| `ChaCha20-Poly1305` | stream-cipher | 256 | Quantum-Resistant (Grover's proof) | First-Party Code (SAST/AST)<br>`src/tls_killswitch/tls_policy.py:17`<br>`src/tls_killswitch/tls_policy.py:18` |
| `SHA-256` | hash | 256 | Quantum-Resistant (Grover's proof) | First-Party Code (SAST/AST)<br>`src/tls_killswitch/tls_policy.py:19`<br>`src/tls_killswitch/tls_policy.py:20`<br>`src/tls_killswitch/tls_policy.py:74`<br>`src/tls_killswitch/audit_log.py:1`<br>`src/tls_killswitch/audit_log.py:18`<br>`src/tls_killswitch/audit_log.py:52`<br>`src/tls_killswitch/audit_log.py:96`<br>`src/tls_killswitch/audit_log.py:146`<br>`src/tls_killswitch/audit_log.py:187`<br>`src/tls_killswitch/killswitch.py:552`<br>`src/tls_killswitch/cli.py:231` |
| `TLS-1.3` | protocol | v1.3 | TLS 1.3 Transport (Enable hybrid X25519MLKEM768 via OpenSSL 3.5+) | First-Party Code (SAST/AST)<br>`src/tls_killswitch/tls_policy.py:127`<br>`src/tls_killswitch/tls_policy.py:128`<br>`src/tls_killswitch/tls_policy.py:140`<br>`src/tls_killswitch/tls_policy.py:158`<br>`src/tls_killswitch/tls_policy.py:161` |
| `HMAC-SHA256` | mac | 256 | Quantum-Resistant (Grover's proof) | First-Party Code (SAST/AST)<br>`src/tls_killswitch/control_server.py:98` |
