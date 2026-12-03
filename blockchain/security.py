import base64
import binascii
import hashlib
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa


def canonical_json(value):
    """Return JSON with the same key order every time."""
    # Signing and verification must turn the same data into the same text.
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def sha256_hex(value):
    """Return the SHA-256 hash as a hexadecimal string."""
    if isinstance(value, str):
        # SHA-256 reads bytes, so convert text to UTF-8 first.
        value = value.encode("utf-8")
    return hashlib.sha256(value).hexdigest()


def hash_json(value):
    """Turn a value into consistent JSON, then hash it."""
    return sha256_hex(canonical_json(value))


def decode_base64(value, label):
    """Decode base64 text and report a clear error when it is invalid."""
    if not isinstance(value, str) or not value:
        raise ValueError(f"{label} is required")
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"{label} must be valid base64") from exc


def import_public_key(public_key_b64):
    """Read an RSA public key sent by the mechanic's browser."""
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
    """Check that the public key matches the signature and payload."""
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
    # Bad signatures or keys should be reported as a failed check, not a crash.
    except (InvalidSignature, ValueError, TypeError, binascii.Error):
        return False


def public_key_fingerprint(public_key_b64):
    """Make a short ID for displaying an RSA public key."""
    key = import_public_key(public_key_b64)
    # Encode the key the same way before hashing it so its ID is repeatable.
    der = key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(der).hexdigest()[:24]

