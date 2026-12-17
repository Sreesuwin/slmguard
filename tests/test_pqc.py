from pathlib import Path

from slmguard.pqc import scan_path, scan_text, to_cbom
from slmguard.pqc.mosca import mosca

DEMO = Path(__file__).resolve().parent.parent / "examples" / "pqc_demo"


def risks(text, name):
    return {(f.algorithm, f.quantum_risk) for f in scan_text(text, name)}


def test_python_rsa_and_md5():
    r = risks("k = rsa.generate_private_key(65537, 2048)\nh = hashlib.md5(b'x')", "a.py")
    assert ("RSA", "high") in r and ("MD5", "classical") in r


def test_language_scoping():
    # A Java-only rule must not fire on a Python file.
    assert not scan_text('KeyPairGenerator.getInstance("RSA")', "a.py")
    assert scan_text('KeyPairGenerator.getInstance("RSA")', "A.java")


def test_pqc_algorithms_marked_safe():
    assert ("NIST PQC (ML-KEM/ML-DSA/SLH-DSA)", "safe") in risks("dk, _ := mlkem.GenerateKey768()", "k.go")


def test_tls_and_ssh_config():
    r = risks("ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384;", "nginx.conf")
    assert ("TLS ECDHE/DHE/RSA key exchange", "high") in r
    pq = scan_text("KexAlgorithms mlkem768x25519-sha256", "sshd_config")
    assert pq and all(f.quantum_risk == "safe" for f in pq)


def test_demo_project_and_cbom():
    findings = scan_path(DEMO)
    assert len({f.file for f in findings}) >= 5
    cbom = to_cbom(findings, "demo")
    assert cbom["bomFormat"] == "CycloneDX" and cbom["specVersion"] == "1.6"
    rsa = next(c for c in cbom["components"] if c["name"] == "RSA")
    assert rsa["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 0


def test_mosca():
    assert mosca(10, 5, 12)["at_risk"] is True
    assert mosca(10, 5, 12)["exposure_years"] == 3
    assert mosca(2, 3, 15)["at_risk"] is False
