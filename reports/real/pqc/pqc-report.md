# PQC-readiness scan: `examples\pqc_demo`

19 findings · high (Shor-breakable): 12 · classically broken: 4 · Grover-reduced: 1 · already PQC: 2

Static pattern-based triage. Confirm each finding in context before acting.

| Risk | Algorithm | Location | Recommendation |
|---|---|---|---|
| classical | DES/3DES | `PaymentCrypto.java:11` | AES-256-GCM or ChaCha20-Poly1305 |
| classical | SHA-1 | `PaymentCrypto.java:12` | SHA-256 / SHA-384 or SHA3-256 |
| classical | TLS 1.0/1.1 / SSLv3 | `nginx.conf:3` | Require TLS 1.3 (TLS 1.2 minimum) |
| classical | MD5 | `token_service.py:15` | SHA-256 / SHA-384 or SHA3-256 |
| high | RSA | `PaymentCrypto.java:8` | Encryption: ML-KEM-768 (FIPS 203); for TLS 1.3 use the hybrid X25519MLKEM768 group while ecosystem support matures. Signatures: ML-DSA-65 (FIPS 204); SLH-DSA (FIPS 205) for long-lived roots of trust and firmware signing |
| high | ECDSA/ECDH | `PaymentCrypto.java:10` | Signatures: ML-DSA-65 (FIPS 204); SLH-DSA (FIPS 205) for long-lived roots of trust and firmware signing. Key agreement: ML-KEM-768 (FIPS 203); for TLS 1.3 use the hybrid X25519MLKEM768 group while ecosystem support matures |
| high | RSA/EC/DSA private key | `legacy_key.pem:1` | Rotate to PQC or hybrid credentials; never commit private keys |
| high | ECDSA/ECDH/EdDSA | `modern_kem.go:13` | Signatures: ML-DSA-65 (FIPS 204); SLH-DSA (FIPS 205) for long-lived roots of trust and firmware signing. Key agreement: ML-KEM-768 (FIPS 203); for TLS 1.3 use the hybrid X25519MLKEM768 group while ecosystem support matures |
| high | TLS ECDHE/DHE/RSA key exchange | `nginx.conf:4` | Enable hybrid X25519MLKEM768 in TLS 1.3 (OpenSSL 3.5+, BoringSSL, recent Go/Java) |
| high | TLS ECDHE/DHE/RSA key exchange | `nginx.conf:5` | Enable hybrid X25519MLKEM768 in TLS 1.3 (OpenSSL 3.5+, BoringSSL, recent Go/Java) |
| high | SSH classical key exchange | `sshd_config:1` | Prefer mlkem768x25519-sha256 / sntrup761x25519-sha512 (OpenSSH 9.0+/9.9+) |
| high | RSA | `token_service.py:6` | Encryption/KEX: ML-KEM-768 (FIPS 203); for TLS 1.3 use the hybrid X25519MLKEM768 group while ecosystem support matures. Signatures: ML-DSA-65 (FIPS 204); SLH-DSA (FIPS 205) for long-lived roots of trust and firmware signing |
| high | ECDSA/ECDH | `token_service.py:7` | Signatures: ML-DSA-65 (FIPS 204); SLH-DSA (FIPS 205) for long-lived roots of trust and firmware signing. Key agreement: ML-KEM-768 (FIPS 203); for TLS 1.3 use the hybrid X25519MLKEM768 group while ecosystem support matures |
| high | JWT RS/ES/PS/EdDSA signing | `token_service.py:11` | Short-lived tokens tolerate this today; plan ML-DSA-65 (FIPS 204); SLH-DSA (FIPS 205) for long-lived roots of trust and firmware signing once JOSE PQC algorithms are standardised |
| high | ECDSA/ECDH/EdDSA | `webhook.js:2` | Signatures: ML-DSA-65 (FIPS 204); SLH-DSA (FIPS 205) for long-lived roots of trust and firmware signing. Key agreement: ML-KEM-768 (FIPS 203); for TLS 1.3 use the hybrid X25519MLKEM768 group while ecosystem support matures |
| high | ECDSA/ECDH/EdDSA | `webhook.js:3` | Signatures: ML-DSA-65 (FIPS 204); SLH-DSA (FIPS 205) for long-lived roots of trust and firmware signing. Key agreement: ML-KEM-768 (FIPS 203); for TLS 1.3 use the hybrid X25519MLKEM768 group while ecosystem support matures |
| low | AES-128 | `nginx.conf:4` | AES-256 for data with a long confidentiality horizon |
| safe | NIST PQC (ML-KEM/ML-DSA/SLH-DSA) | `modern_kem.go:4` | Already quantum-safe; verify parameter set and hybrid mode |
| safe | NIST PQC (ML-KEM/ML-DSA/SLH-DSA) | `modern_kem.go:11` | Already quantum-safe; verify parameter set and hybrid mode |
