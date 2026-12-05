import base64
import os
import sqlite3
import tempfile
import unittest
from contextlib import closing
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from blockchain.blockchain import create_app
from blockchain_client.blockchain_client import app as client_app
from blockchain.security import canonical_json


VIN = "1HGCM82633A004352"


def public_key_b64(private_key):
    public_key = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return base64.b64encode(public_key).decode("ascii")


def sign_payload(private_key, payload):
    signature = private_key.sign(
        canonical_json(payload).encode("utf-8"),
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=32,
        ),
        hashes.SHA256(),
    )
    return base64.b64encode(signature).decode("ascii")


class VehicleChainApiTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.database_path = os.path.join(self.temp_dir.name, "test.sqlite3")
        self.app = create_app(self.database_path, admin_token="test-admin-token")
        self.app.config["TESTING"] = True
        self.client = self.app.test_client()
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.public_key = public_key_b64(self.key)

    def tearDown(self):
        self.temp_dir.cleanup()

    def authorize(self, name="Alex Morgan", private_key=None):
        key = private_key or self.key
        public_key = public_key_b64(key)
        response = self.client.post(
            "/api/mechanics/authorize",
            json={"name": name, "public_key": public_key},
            headers={"X-Admin-Token": "test-admin-token"},
        )
        return response, public_key

    def register_vehicle(self, vin=VIN):
        return self.client.post(
            "/api/vehicles",
            json={"vin": vin, "make": "Honda", "model": "Accord", "year": 2022},
        )

    def make_record(self, record_id, odometer, public_key=None, name="Alex Morgan"):
        return {
            "record_id": record_id,
            "vin": VIN,
            "service_date": "2026-11-30",
            "odometer_km": odometer,
            "description": "Oil and filter change",
            "mechanic_name": name,
            "mechanic_public_key": public_key or self.public_key,
        }

    def submit_record(self, record, key=None, signature=None):
        signature = signature or sign_payload(key or self.key, record)
        return self.client.post(
            "/api/service-records",
            json={"record": record, "signature": signature},
        )

    def test_node_and_client_pages_render(self):
        node_response = self.client.get("/")
        self.assertEqual(node_response.status_code, 200)
        self.assertIn("VehicleChain ledger node", node_response.get_data(as_text=True))

        client_response = client_app.test_client().get("/")
        self.assertEqual(client_response.status_code, 200)
        html = client_response.get_data(as_text=True)
        self.assertIn('id="vehicle-form"', html)
        self.assertIn('id="service-form"', html)
        self.assertIn("Mechanic access", html)

    def test_chain_persists_when_the_node_restarts(self):
        self.assertEqual(self.register_vehicle().status_code, 201)
        restarted_app = create_app(self.database_path, admin_token="test-admin-token")
        restarted_app.config["TESTING"] = True
        response = restarted_app.test_client().get("/api/chain/verify")
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.get_json()["valid"])
        self.assertEqual(response.get_json()["length"], 2)

    def test_vehicle_registration_creates_verifiable_chain_entry(self):
        response = self.register_vehicle()
        self.assertEqual(response.status_code, 201)
        self.assertEqual(response.get_json()["block"]["transactions"][0]["type"], "vehicle_registered")

        verification = self.client.get("/api/vehicles/" + VIN + "/verify").get_json()
        self.assertTrue(verification["integrity_valid"])
        self.assertTrue(verification["chain_valid"])
        self.assertEqual(verification["record_count"], 0)

    def test_duplicate_and_invalid_vins_are_rejected(self):
        self.assertEqual(self.register_vehicle().status_code, 201)
        self.assertEqual(self.register_vehicle().status_code, 409)
        invalid = self.register_vehicle("INVALID")
        self.assertEqual(invalid.status_code, 400)

    def test_only_admin_can_authorize_a_mechanic_key(self):
        response = self.client.post(
            "/api/mechanics/authorize",
            json={"name": "Alex Morgan", "public_key": self.public_key},
            headers={"X-Admin-Token": "wrong"},
        )
        self.assertEqual(response.status_code, 403)
        authorized, _ = self.authorize()
        self.assertEqual(authorized.status_code, 201)

    def test_rejects_rsa_keys_below_2048_bits(self):
        weak_key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
        response, _ = self.authorize(private_key=weak_key)
        self.assertEqual(response.status_code, 400)

    def test_authorized_signed_service_record_can_be_verified(self):
        self.authorize()
        self.register_vehicle()
        record = self.make_record("record-001", 84000)
        response = self.submit_record(record)
        self.assertEqual(response.status_code, 201)
        self.assertFalse(response.get_json()["odometer_rollback"])

        history = self.client.get("/api/vehicles/" + VIN + "/history").get_json()
        self.assertEqual(len(history["records"]), 1)
        verification = self.client.get("/api/vehicles/" + VIN + "/verify").get_json()
        self.assertTrue(verification["integrity_valid"])
        self.assertTrue(verification["service_records_valid"])

    def test_unauthorized_mechanic_and_invalid_signature_are_rejected(self):
        self.register_vehicle()
        record = self.make_record("record-unauthorized", 84000)
        response = self.submit_record(record)
        self.assertEqual(response.status_code, 403)

        self.authorize()
        bad_signature = base64.b64encode(b"not-a-valid-signature").decode("ascii")
        response = self.submit_record(record, signature=bad_signature)
        self.assertEqual(response.status_code, 400)

    def test_odometer_rollback_is_flagged_without_breaking_auditable_integrity(self):
        self.authorize()
        self.register_vehicle()
        first = self.make_record("record-100", 100000)
        second = self.make_record("record-099", 99000)
        self.assertEqual(self.submit_record(first).status_code, 201)
        response = self.submit_record(second)
        self.assertEqual(response.status_code, 201)
        self.assertTrue(response.get_json()["odometer_rollback"])

        verification = self.client.get("/api/vehicles/" + VIN + "/verify").get_json()
        self.assertTrue(verification["integrity_valid"])
        self.assertEqual(len(verification["odometer_anomalies"]), 1)

    def test_sqlite_record_tampering_fails_history_verification(self):
        self.authorize()
        self.register_vehicle()
        record = self.make_record("record-tamper", 84000)
        self.assertEqual(self.submit_record(record).status_code, 201)

        with closing(sqlite3.connect(self.database_path)) as connection:
            with connection:
                connection.execute(
                    "UPDATE service_records SET description = ? WHERE record_id = ?",
                    ("Changed after signing", "record-tamper"),
                )

        verification = self.client.get("/api/vehicles/" + VIN + "/verify").get_json()
        self.assertFalse(verification["integrity_valid"])
        self.assertFalse(verification["service_records_valid"])

    def test_block_tampering_fails_chain_validation(self):
        self.register_vehicle()
        with closing(sqlite3.connect(self.database_path)) as connection:
            with connection:
                connection.execute(
                    "UPDATE blocks SET transactions_json = ? WHERE block_index = 1",
                    ("[]",),
                )

        verification = self.client.get("/api/chain/verify").get_json()
        self.assertFalse(verification["valid"])

if __name__ == "__main__":
    unittest.main()

