"""Detection rules for quantum-vulnerable and classically weak cryptography.

Risk classes
------------
``high``       Public-key schemes whose security rests on factoring or discrete
               logarithms (RSA, DSA, DH, ECDH, ECDSA, EdDSA, X25519). Shor's
               algorithm on a cryptographically relevant quantum computer (CRQC)
               breaks them outright; data encrypted today is exposed to
               harvest-now-decrypt-later (HNDL) collection.
``classical``  Already broken or deprecated without any quantum computer
               (MD5, SHA-1, DES/3DES, RC4). Fix first.
``low``        Symmetric primitives whose effective strength Grover's algorithm
               reduces (e.g. AES-128). NIST still treats AES-128 as quantum
               security category 1; prefer AES-256 for long-lived data.
``safe``       NIST post-quantum algorithms already in use (informational).
"""

from __future__ import annotations

import re
from dataclasses import dataclass

KEM = ("ML-KEM-768 (FIPS 203); for TLS 1.3 use the hybrid X25519MLKEM768 group "
       "while ecosystem support matures")
SIG = "ML-DSA-65 (FIPS 204); SLH-DSA (FIPS 205) for long-lived roots of trust and firmware signing"
HASH = "SHA-256 / SHA-384 or SHA3-256"
SYM = "AES-256-GCM or ChaCha20-Poly1305"


@dataclass(frozen=True)
class Rule:
    id: str
    algorithm: str
    primitive: str          # CycloneDX 1.6 primitive: pke, signature, key-agree, hash, block-cipher, stream-cipher, kem
    risk: str               # high | classical | low | safe
    pattern: re.Pattern
    recommendation: str
    languages: tuple[str, ...] = ()  # file suffixes; empty = any text file


def r(pattern: str, flags: int = re.I) -> re.Pattern:
    return re.compile(pattern, flags)


PY, JAVA, JS, GO = (".py",), (".java", ".kt"), (".js", ".ts", ".mjs", ".cjs"), (".go",)
CODE = PY + JAVA + JS + GO

RULES: list[Rule] = [
    # ---- RSA
    Rule("PY-RSA", "RSA", "pke", "high", r(r"rsa\.generate_private_key|RSA\.generate\(|from Crypto\.PublicKey import RSA|paramiko\.RSAKey|padding\.OAEP"), f"Encryption/KEX: {KEM}. Signatures: {SIG}", PY),
    Rule("JAVA-RSA", "RSA", "pke", "high", r(r"getInstance\(\s*\"RSA[\"/]|with ?RSA\"", 0), f"Encryption: {KEM}. Signatures: {SIG}", JAVA),
    Rule("JS-RSA", "RSA", "pke", "high", r(r"generateKeyPair(Sync)?\(\s*['\"]rsa|RSA-OAEP|RSASSA-PKCS1|RSA-PSS"), f"Encryption: {KEM}. Signatures: {SIG}", JS),
    Rule("GO-RSA", "RSA", "pke", "high", r(r"rsa\.(GenerateKey|EncryptOAEP|SignPKCS1v15|SignPSS)", 0), f"Encryption: {KEM}. Signatures: {SIG}", GO),
    # ---- Elliptic curve / DH / DSA
    Rule("PY-EC", "ECDSA/ECDH", "signature", "high", r(r"ec\.generate_private_key|ec\.SECP\d+R1|ec\.ECDH\(|ECDSA\("), f"Signatures: {SIG}. Key agreement: {KEM}", PY),
    Rule("PY-EDX", "Ed25519/X25519", "signature", "high", r(r"(Ed|X)(25519|448)PrivateKey"), f"Signatures: {SIG}. Key agreement: {KEM}", PY),
    Rule("PY-DH", "Diffie-Hellman", "key-agree", "high", r(r"dh\.generate_parameters|DHParameterNumbers"), KEM, PY),
    Rule("PY-DSA", "DSA", "signature", "high", r(r"dsa\.generate_private_key|DSA\.generate\("), SIG, PY),
    Rule("JAVA-EC", "ECDSA/ECDH", "signature", "high", r(r"getInstance\(\s*\"(EC|ECDSA|ECDH|SHA\d+withECDSA|Ed25519|X25519|EdDSA)\"", 0), f"Signatures: {SIG}. Key agreement: {KEM}", JAVA),
    Rule("JAVA-DH", "Diffie-Hellman/DSA", "key-agree", "high", r(r"getInstance\(\s*\"(DH|DiffieHellman|DSA|SHA\d+withDSA)\"", 0), f"{KEM}; signatures {SIG}", JAVA),
    Rule("JS-EC", "ECDSA/ECDH/EdDSA", "signature", "high", r(r"generateKeyPair(Sync)?\(\s*['\"](ec|ed25519|ed448|x25519|x448|dsa|dh)['\"]|createECDH|createDiffieHellman|name:\s*['\"](ECDSA|ECDH|Ed25519|X25519)"), f"Signatures: {SIG}. Key agreement: {KEM}", JS),
    Rule("GO-EC", "ECDSA/ECDH/EdDSA", "signature", "high", r(r"ecdsa\.(GenerateKey|Sign)|ecdh\.(P256|P384|P521|X25519)\(|ed25519\.GenerateKey|elliptic\.P(256|384|521)\(", 0), f"Signatures: {SIG}. Key agreement: {KEM}", GO),
    # ---- Keys, certificates, protocol configuration (any file)
    Rule("KEY-PEM", "RSA/EC/DSA private key", "pke", "high", r(r"-----BEGIN (RSA|EC|DSA|OPENSSH) PRIVATE KEY-----", 0), "Rotate to PQC or hybrid credentials; never commit private keys", ()),
    Rule("SSH-KEY", "SSH RSA/ECDSA/Ed25519", "signature", "high", r(r"\b(ssh-rsa|ecdsa-sha2-nistp\d+|ssh-ed25519) AAAA", 0), "Plan migration of SSH host/user keys; enable sntrup761x25519-sha512 or mlkem768x25519-sha256 key exchange", ()),
    Rule("SSH-KEX", "SSH classical key exchange", "key-agree", "high", r(r"KexAlgorithms\s+(?!.*(mlkem|sntrup)).*(diffie-hellman|ecdh|curve25519)"), "Prefer mlkem768x25519-sha256 / sntrup761x25519-sha512 (OpenSSH 9.0+/9.9+)", ()),
    Rule("TLS-KEX", "TLS ECDHE/DHE/RSA key exchange", "key-agree", "high", r(r"\b(ECDHE|DHE|kRSA)-[A-Z0-9-]+|ssl_ecdh_curve|ecdhCurve|Groups\s*=\s*(?!.*MLKEM)"), "Enable hybrid X25519MLKEM768 in TLS 1.3 (OpenSSL 3.5+, BoringSSL, recent Go/Java)", ()),
    Rule("OPENSSL-CLI", "RSA/EC key generation", "pke", "high", r(r"-newkey\s+(rsa|ec)|genrsa|ecparam\s+-genkey|ssh-keygen\s+-t\s+(rsa|ecdsa|ed25519)"), f"{SIG}; track PQC certificate support in your CA", ()),
    Rule("JWT-ALG", "JWT RS/ES/PS/EdDSA signing", "signature", "high", r(r"['\"](RS|ES|PS)(256|384|512)['\"]|['\"]EdDSA['\"]"), f"Short-lived tokens tolerate this today; plan {SIG} once JOSE PQC algorithms are standardised", CODE + (".json", ".yaml", ".yml")),
    # ---- Classically broken
    Rule("HASH-MD5", "MD5", "hash", "classical", r(r"\bmd5\b|MD5\(|\"MD5\""), HASH, ()),
    Rule("HASH-SHA1", "SHA-1", "hash", "classical", r(r"\bsha1\b|\"SHA-?1\"|SHA1\(|hashlib\.sha1"), HASH, ()),
    Rule("CIPHER-DES", "DES/3DES", "block-cipher", "classical", r(r"\b(DESede|TripleDES|3DES|DES3|DES\.new|des-ede3|\"DES/)"), SYM, ()),
    Rule("CIPHER-RC4", "RC4", "stream-cipher", "classical", r(r"\b(RC4|ARC4|arcfour)\b"), SYM, ()),
    Rule("TLS-OLD", "TLS 1.0/1.1 / SSLv3", "other", "classical", r(r"TLSv1(\.0|\.1)?\b(?!\.[23])|SSLv3|PROTOCOL_TLSv1\b"), "Require TLS 1.3 (TLS 1.2 minimum)", ()),
    # ---- Grover-affected symmetric
    Rule("AES-128", "AES-128", "block-cipher", "low", r(r"aes-?128|AES128|key_size\s*=\s*128|urandom\(16\)\s*#\s*aes"), "AES-256 for data with a long confidentiality horizon", ()),
    # ---- Already post-quantum (informational)
    Rule("PQC-PRESENT", "NIST PQC (ML-KEM/ML-DSA/SLH-DSA)", "kem", "safe", r(r"ML-?KEM|ML-?DSA|SLH-?DSA|Kyber|Dilithium|SPHINCS|X25519MLKEM768|liboqs|\boqs\b"), "Already quantum-safe; verify parameter set and hybrid mode", ()),
]
