import base64
import unittest

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

from blockchain.security import (
    canonical_json,
    hash_json,
    import_public_key,
    public_key_fingerprint,
    verify_signature,
)


def encode_public_key(private_key):
    public_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return base64.b64encode(public_bytes).decode("ascii")


class SecurityTests(unittest.TestCase):
    def setUp(self):
        self.private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
        )
        self.public_key = encode_public_key(self.private_key)
        self.payload = {"vin": "1ABCDEF0000000001", "odometer_km": 84000}

    def sign_payload(self, payload, private_key=None):
        key = private_key or self.private_key
        signature = key.sign(
            canonical_json(payload).encode("utf-8"),
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=32,
            ),
            hashes.SHA256(),
        )
        return base64.b64encode(signature).decode("ascii")

    def test_canonical_json_ignores_dictionary_key_order(self):
        self.assertEqual(
            canonical_json({"b": 2, "a": 1}),
            canonical_json({"a": 1, "b": 2}),
        )

    def test_canonical_json_rejects_nan(self):
        with self.assertRaises(ValueError):
            canonical_json({"reading": float("nan")})

    def test_hash_changes_when_payload_changes(self):
        self.assertNotEqual(hash_json({"reading": 10}), hash_json({"reading": 11}))

    def test_valid_signature_is_accepted(self):
        signature = self.sign_payload(self.payload)
        self.assertTrue(verify_signature(self.payload, signature, self.public_key))

    def test_tampered_payload_is_rejected(self):
        signature = self.sign_payload(self.payload)
        changed_payload = dict(self.payload, odometer_km=1)
        self.assertFalse(
            verify_signature(changed_payload, signature, self.public_key)
        )

    def test_malformed_signature_base64_is_rejected(self):
        self.assertFalse(
            verify_signature(self.payload, "not-base64!", self.public_key)
        )

    def test_malformed_public_key_base64_is_rejected(self):
        signature = self.sign_payload(self.payload)
        self.assertFalse(
            verify_signature(self.payload, signature, "not-base64!")
        )

    def test_non_rsa_public_key_is_rejected(self):
        ec_key = ec.generate_private_key(ec.SECP256R1())
        signature = self.sign_payload(self.payload)
        self.assertFalse(
            verify_signature(self.payload, signature, encode_public_key(ec_key))
        )

    def test_signature_from_another_key_is_rejected(self):
        other_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
        )
        signature = self.sign_payload(self.payload, private_key=other_key)
        self.assertFalse(
            verify_signature(self.payload, signature, self.public_key)
        )

    def test_weak_rsa_key_is_rejected(self):
        weak_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=1024,
        )
        with self.assertRaises(ValueError):
            import_public_key(encode_public_key(weak_key))

    def test_fingerprint_is_repeatable(self):
        self.assertEqual(
            public_key_fingerprint(self.public_key),
            public_key_fingerprint(self.public_key),
        )


if __name__ == "__main__":
    unittest.main()
