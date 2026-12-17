import hashlib

import jwt
from cryptography.hazmat.primitives.asymmetric import ec, rsa

signing_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
session_key = ec.generate_private_key(ec.SECP256R1())


def issue(claims: dict) -> str:
    return jwt.encode(claims, signing_key, algorithm="RS256")


def fingerprint(data: bytes) -> str:
    return hashlib.md5(data).hexdigest()
