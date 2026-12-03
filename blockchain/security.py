import base64
import binascii
import hashlib
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa


def canonical_json(value):
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def sha256_hex(value):
    if isinstance(value, str):
        value = value.encode("utf-8")
    return hashlib.sha256(value).hexdigest()


def hash_json(value):
    return sha256_hex(canonical_json(value))


def decode_base64(value, label):
    if not isinstance(value, str) or not value:
        raise ValueError(f"{label} is required")
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"{label} must be valid base64") from exc


def import_public_key(public_key_b64):
    der = decode_base64(public_key_b64, "public_key")
    try:
        key = serialization.load_der_public_key(der)
    except (ValueError, TypeError) as exc:
        raise ValueError("public_key is not a valid RSA key") from exc
    if not isinstance(key, rsa.RSAPublicKey):
        raise ValueError("public_key must be an RSA public key")
    if key.key_size < 2048:
        raise ValueError("RSA keys must be at least 2048 bits")
    return key


def verify_signature(payload, signature_b64, public_key_b64):
    try:
        key = import_public_key(public_key_b64)
        signature = decode_base64(signature_b64, "signature")
        key.verify(
            signature,
            canonical_json(payload).encode("utf-8"),
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=32,
            ),
            hashes.SHA256(),
        )
        return True
    except (InvalidSignature, ValueError, TypeError, binascii.Error):
        return False


def public_key_fingerprint(public_key_b64):
    key = import_public_key(public_key_b64)
    der = key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(der).hexdigest()[:24]

