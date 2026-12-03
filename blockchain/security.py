import base64
import binascii
import hashlib
import json
from typing import Any, Union

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa


def canonical_json(value: Any) -> str:
    """Serialize a value as deterministic, compact JSON for signing and hashing."""
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def sha256_hex(value: Union[str, bytes]) -> str:
    """Return the SHA-256 digest of text or bytes as lowercase hexadecimal."""
    if isinstance(value, str):
        value = value.encode("utf-8")
    return hashlib.sha256(value).hexdigest()


def hash_json(value: Any) -> str:
    """Hash a JSON-compatible value using the project's canonical encoding."""
    return sha256_hex(canonical_json(value))


def decode_base64(value: str, label: str) -> bytes:
    """Decode a required base64 string, rejecting invalid characters."""
    if not isinstance(value, str) or not value:
        raise ValueError(f"{label} is required")
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"{label} must be valid base64") from exc


def import_public_key(public_key_b64: str) -> rsa.RSAPublicKey:
    """Load an RSA public key from base64-encoded DER."""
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


def verify_signature(payload: Any, signature_b64: str, public_key_b64: str) -> bool:
    """Verify an RSA-PSS/SHA-256 signature over a canonical JSON payload."""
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


def public_key_fingerprint(public_key_b64: str) -> str:
    """Return a short, stable SHA-256 identifier for an RSA public key."""
    key = import_public_key(public_key_b64)
    der = key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(der).hexdigest()[:24]

