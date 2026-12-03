from datetime import date, datetime, timezone
from pathlib import Path
import hmac
import os
import re
import secrets
import sqlite3

from flask import Flask, jsonify, render_template, request
from flask_cors import CORS

from .database import db_session, init_db
from .ledger import Blockchain
from .security import hash_json, import_public_key, public_key_fingerprint, verify_signature


PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DATABASE = PROJECT_ROOT / "vehiclechain.sqlite3"
VIN_PATTERN = re.compile(r"^[A-HJ-NPR-Z0-9]{17}$")
RECORD_ID_PATTERN = re.compile(r"^[A-Za-z0-9-]{1,64}$")


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def normalize_vin(value):
    if not isinstance(value, str):
        return None
    vin = value.strip().upper()
    return vin if VIN_PATTERN.fullmatch(vin) else None


def create_app(db_path=None, admin_token=None):
    # Make an app instance so tests can use a separate temporary database.
    app = Flask(__name__, template_folder="templates", static_folder="static")
    app.config["DATABASE_PATH"] = str(db_path or DEFAULT_DATABASE)

    token = admin_token
    if token is None:
        token = os.environ.get("VEHICLECHAIN_ADMIN_TOKEN")
    app.config["ADMIN_TOKEN"] = token or secrets.token_urlsafe(24)

    initialized = {"done": False}

    @app.before_request
    def initialize_storage():
        if not initialized["done"]:
            # Set up SQLite and the ledger only once for this Flask app.
            init_db(app.config["DATABASE_PATH"])
            app.extensions["vehiclechain_ledger"] = Blockchain(app.config["DATABASE_PATH"])
            initialized["done"] = True

    # The web page uses port 8000 and sends requests to the API on port 5001.
    CORS(
        app,
        origins=["http://127.0.0.1:8000", "http://localhost:8000"],
        allow_headers=["Content-Type", "X-Admin-Token"],
        methods=["GET", "POST", "OPTIONS"],
    )

    def ledger():
        return app.extensions["vehiclechain_ledger"]

    def json_error(message, status):
        return jsonify({"error": message}), status

    def get_vehicle(vin):
        with db_session(app.config["DATABASE_PATH"]) as connection:
            row = connection.execute(
                "SELECT vin, make, model, year, registered_at FROM vehicles WHERE vin = ?",
                (vin,),
            ).fetchone()
        return dict(row) if row else None

    # Page routes show the ledger node's own screens.
    @app.get("/")
    def node_home():
        return render_template("index.html")

    @app.get("/configure")
    def configure():
        return render_template("configure.html")

    @app.get("/api/status")
    def api_status():
        with db_session(app.config["DATABASE_PATH"]) as connection:
            vehicle_count = connection.execute("SELECT COUNT(*) FROM vehicles").fetchone()[0]
            mechanic_count = connection.execute(
                "SELECT COUNT(*) FROM mechanics WHERE authorized = 1"
            ).fetchone()[0]
        chain = ledger().get_chain()
        return jsonify(
            {
                "service": "VehicleChain permissioned ledger",
                "chain_length": len(chain),
                "chain_valid": ledger().verify_chain(chain),
                "vehicles": vehicle_count,
                "authorized_mechanics": mechanic_count,
            }
        )

    @app.get("/api/vehicles")
    def list_vehicles():
        with db_session(app.config["DATABASE_PATH"]) as connection:
            rows = connection.execute(
                """
                SELECT vin, make, model, year, registered_at
                FROM vehicles ORDER BY registered_at DESC, vin
                """
            ).fetchall()
        vehicles = []
        for row in rows:
            vehicles.append(dict(row))
        return jsonify({"vehicles": vehicles})

    # Vehicle registration validates the VIN, saves the vehicle, and adds a ledger block.
    @app.post("/api/vehicles")
    def register_vehicle():
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return json_error("Send vehicle details as JSON.", 400)

        vin = normalize_vin(data.get("vin"))
        if not vin:
            return json_error("VIN must contain 17 valid letters or digits.", 400)

        make = str(data.get("make", "")).strip()
        model = str(data.get("model", "")).strip()
        if len(make) > 100 or len(model) > 100:
            return json_error("Make and model must each be 100 characters or fewer.", 400)

        year = data.get("year")
        if year in ("", None):
            year = None
        else:
            try:
                year = int(year)
            except (TypeError, ValueError):
                return json_error("Year must be a whole number.", 400)
            if year < 1886 or year > datetime.now().year + 1:
                return json_error("Enter a plausible vehicle year.", 400)

        registered_at = utc_now()
        transaction = {
            "type": "vehicle_registered",
            "vin": vin,
            "make": make,
            "model": model,
            "year": year,
            "registered_at": registered_at,
        }
        try:
            with db_session(app.config["DATABASE_PATH"]) as connection:
                if connection.execute(
                    "SELECT 1 FROM vehicles WHERE vin = ?", (vin,)
                ).fetchone():
                    return json_error("That VIN is already registered.", 409)
                connection.execute(
                    """
                    INSERT INTO vehicles(vin, make, model, year, registered_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (vin, make, model, year, registered_at),
                )
                block = ledger().add_transaction(transaction, connection=connection)
        except sqlite3.IntegrityError:
            return json_error("That VIN is already registered.", 409)
        except ValueError as exc:
            return json_error(str(exc), 409)

        return jsonify({"vehicle": get_vehicle(vin), "block": block}), 201

    @app.get("/api/mechanics")
    def list_mechanics():
        with db_session(app.config["DATABASE_PATH"]) as connection:
            rows = connection.execute(
                """
                SELECT name, public_key, created_at
                FROM mechanics WHERE authorized = 1 ORDER BY name
                """
            ).fetchall()
        mechanics = []
        for row in rows:
            mechanic = {
                "name": row["name"],
                "fingerprint": public_key_fingerprint(row["public_key"]),
                "created_at": row["created_at"],
            }
            mechanics.append(mechanic)
        return jsonify({"mechanics": mechanics})

    # Only the administrator can add a mechanic's public key to the allow-list.
    @app.post("/api/mechanics/authorize")
    def authorize_mechanic():
        supplied_token = request.headers.get("X-Admin-Token", "")
        expected_token = app.config["ADMIN_TOKEN"]
        if not hmac.compare_digest(str(supplied_token), str(expected_token)):
            return json_error("Admin token is missing or incorrect.", 403)

        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return json_error("Send the mechanic details as JSON.", 400)

        name = str(data.get("name", "")).strip()
        public_key = data.get("public_key")
        if not name or len(name) > 120:
            return json_error("Mechanic name is required and must be 120 characters or fewer.", 400)
        try:
            import_public_key(public_key)
        except ValueError as exc:
            return json_error(str(exc), 400)

        created_at = utc_now()
        with db_session(app.config["DATABASE_PATH"]) as connection:
            connection.execute(
                """
                INSERT INTO mechanics(public_key, name, authorized, created_at)
                VALUES (?, ?, 1, ?)
                ON CONFLICT(public_key) DO UPDATE SET
                    name = excluded.name,
                    authorized = 1
                """,
                (public_key, name, created_at),
            )
        return jsonify(
            {
                "message": "Mechanic public key authorized.",
                "name": name,
                "fingerprint": public_key_fingerprint(public_key),
            }
        ), 201

    # A mechanic signs the record before it reaches this route.
    @app.post("/api/service-records")
    def add_service_record():
        data = request.get_json(silent=True)
        if not isinstance(data, dict) or not isinstance(data.get("record"), dict):
            return json_error("Send a signed record object as JSON.", 400)

        source = data["record"]
        record_id = str(source.get("record_id", "")).strip()
        if not RECORD_ID_PATTERN.fullmatch(record_id):
            return json_error("Record ID is missing or invalid.", 400)

        vin = normalize_vin(source.get("vin"))
        if not vin:
            return json_error("VIN must contain 17 valid letters or digits.", 400)

        service_date = str(source.get("service_date", "")).strip()
        try:
            date.fromisoformat(service_date)
        except ValueError:
            return json_error("Service date must use YYYY-MM-DD format.", 400)

        odometer = source.get("odometer_km")
        if isinstance(odometer, bool) or not isinstance(odometer, int) or odometer < 0:
            return json_error("Odometer must be a non-negative whole number in kilometres.", 400)

        description = str(source.get("description", "")).strip()
        if not description or len(description) > 1000:
            return json_error("Service description is required and must be 1,000 characters or fewer.", 400)

        mechanic_name = str(source.get("mechanic_name", "")).strip()
        public_key = source.get("mechanic_public_key")
        signature = data.get("signature")
        if not mechanic_name:
            return json_error("Mechanic name is required.", 400)

        payload = {
            "record_id": record_id,
            "vin": vin,
            "service_date": service_date,
            "odometer_km": odometer,
            "description": description,
            "mechanic_name": mechanic_name,
            "mechanic_public_key": public_key,
        }

        try:
            import_public_key(public_key)
        except ValueError as exc:
            return json_error(str(exc), 400)

        if not verify_signature(payload, signature, public_key):
            return json_error("RSA-PSS signature verification failed.", 400)

        submitted_at = utc_now()
        try:
            with db_session(app.config["DATABASE_PATH"]) as connection:
                vehicle = connection.execute(
                    "SELECT 1 FROM vehicles WHERE vin = ?", (vin,)
                ).fetchone()
                if not vehicle:
                    return json_error("Register this VIN before adding service records.", 404)

                mechanic = connection.execute(
                    """
                    SELECT name FROM mechanics
                    WHERE public_key = ? AND authorized = 1
                    """,
                    (public_key,),
                ).fetchone()
                if not mechanic or mechanic["name"] != mechanic_name:
                    return json_error("This RSA key is not authorized for that mechanic.", 403)

                if connection.execute(
                    "SELECT 1 FROM service_records WHERE record_id = ?", (record_id,)
                ).fetchone():
                    return json_error("That service record ID has already been used.", 409)

                prior = connection.execute(
                    "SELECT MAX(odometer_km) AS max_odometer FROM service_records WHERE vin = ?",
                    (vin,),
                ).fetchone()
                max_odometer = prior["max_odometer"]
                rollback = False
                if max_odometer is not None and odometer < max_odometer:
                    rollback = True

                # The record hash commits to the data and its mechanic's signature.
                record_hash = hash_json(
                    {
                        "payload": payload,
                        "signature": signature,
                        "odometer_rollback": rollback,
                    }
                )
                connection.execute(
                    """
                    INSERT INTO service_records(
                        record_id, vin, service_date, odometer_km, description,
                        mechanic_name, mechanic_public_key, signature,
                        odometer_rollback, record_hash, submitted_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        record_id,
                        vin,
                        service_date,
                        odometer,
                        description,
                        mechanic_name,
                        public_key,
                        signature,
                        int(rollback),
                        record_hash,
                        submitted_at,
                    ),
                )
                transaction = {
                    "type": "service_record_added",
                    "record_id": record_id,
                    "vin": vin,
                    "record_hash": record_hash,
                    "mechanic_public_key": public_key,
                    "signature": signature,
                    "odometer_rollback": rollback,
                }
                block = ledger().add_transaction(transaction, connection=connection)
        except sqlite3.IntegrityError:
            return json_error("The record could not be saved because it conflicts with existing data.", 409)
        except ValueError as exc:
            return json_error(str(exc), 409)

        warning = None
        if rollback:
            warning = "This reading is lower than a previous reading for this VIN."

        return jsonify(
            {
                "message": "Signed service record added to VehicleChain.",
                "record_id": record_id,
                "record_hash": record_hash,
                "odometer_rollback": rollback,
                "warning": warning,
                "block": block,
            }
        ), 201

    # History returns the saved records. Verification checks their hashes and signatures.
    @app.get("/api/vehicles/<vin>/history")
    def vehicle_history(vin):
        normalized = normalize_vin(vin)
        if not normalized:
            return json_error("VIN must contain 17 valid letters or digits.", 400)
        vehicle = get_vehicle(normalized)
        if not vehicle:
            return json_error("Vehicle was not found.", 404)

        with db_session(app.config["DATABASE_PATH"]) as connection:
            rows = connection.execute(
                """
                SELECT record_id, vin, service_date, odometer_km, description,
                       mechanic_name, odometer_rollback, record_hash, submitted_at
                FROM service_records
                WHERE vin = ?
                ORDER BY submitted_at, record_id
                """,
                (normalized,),
            ).fetchall()
        records = []
        for row in rows:
            records.append(dict(row))
        return jsonify({"vehicle": vehicle, "records": records})

    @app.get("/api/vehicles/<vin>/verify")
    def verify_vehicle(vin):
        normalized = normalize_vin(vin)
        if not normalized:
            return json_error("VIN must contain 17 valid letters or digits.", 400)
        vehicle = get_vehicle(normalized)
        if not vehicle:
            return json_error("Vehicle was not found.", 404)

        chain = ledger().get_chain()
        chain_valid = ledger().verify_chain(chain)
        transactions = []
        for block in chain:
            for transaction in block.get("transactions", []):
                transactions.append(transaction)

        has_registration = False
        for transaction in transactions:
            if (
                transaction.get("type") == "vehicle_registered"
                and transaction.get("vin") == normalized
            ):
                has_registration = True
                break

        with db_session(app.config["DATABASE_PATH"]) as connection:
            rows = connection.execute(
                """
                SELECT record_id, vin, service_date, odometer_km, description,
                       mechanic_name, mechanic_public_key, signature,
                       odometer_rollback, record_hash, submitted_at
                FROM service_records
                WHERE vin = ?
                ORDER BY submitted_at, record_id
                """,
                (normalized,),
            ).fetchall()

        records_valid = True
        anomalies = []
        max_odometer = None
        for row in rows:
            payload = {
                "record_id": row["record_id"],
                "vin": row["vin"],
                "service_date": row["service_date"],
                "odometer_km": row["odometer_km"],
                "description": row["description"],
                "mechanic_name": row["mechanic_name"],
                "mechanic_public_key": row["mechanic_public_key"],
            }
            rollback = bool(row["odometer_rollback"])
            expected_rollback = False
            if max_odometer is not None and row["odometer_km"] < max_odometer:
                expected_rollback = True

            expected_hash = hash_json(
                {
                    "payload": payload,
                    "signature": row["signature"],
                    "odometer_rollback": rollback,
                }
            )
            matching_transaction_count = 0
            for transaction in transactions:
                transaction_matches_record = (
                    transaction.get("type") == "service_record_added"
                    and transaction.get("record_id") == row["record_id"]
                    and transaction.get("vin") == normalized
                    and transaction.get("record_hash") == row["record_hash"]
                    and transaction.get("signature") == row["signature"]
                    and transaction.get("mechanic_public_key") == row["mechanic_public_key"]
                    and transaction.get("odometer_rollback") == rollback
                )
                if transaction_matches_record:
                    matching_transaction_count += 1
            valid = (
                expected_hash == row["record_hash"]
                and verify_signature(payload, row["signature"], row["mechanic_public_key"])
                and rollback == expected_rollback
                and matching_transaction_count == 1
            )
            records_valid = records_valid and valid
            if rollback:
                anomalies.append(
                    {
                        "record_id": row["record_id"],
                        "service_date": row["service_date"],
                        "odometer_km": row["odometer_km"],
                    }
                )
            if max_odometer is None or row["odometer_km"] > max_odometer:
                max_odometer = row["odometer_km"]

        integrity_valid = chain_valid and has_registration and records_valid
        return jsonify(
            {
                "vin": normalized,
                "integrity_valid": integrity_valid,
                "chain_valid": chain_valid,
                "vehicle_registration_on_chain": has_registration,
                "service_records_valid": records_valid,
                "record_count": len(rows),
                "odometer_anomalies": anomalies,
            }
        )

    @app.get("/api/chain")
    def get_chain():
        chain = ledger().get_chain()
        return jsonify({"chain": chain, "length": len(chain)})

    @app.get("/api/chain/verify")
    def verify_chain():
        chain = ledger().get_chain()
        valid = ledger().verify_chain(chain)
        return jsonify({"valid": valid, "length": len(chain)})

    return app


app = create_app()


if __name__ == "__main__":
    if not os.environ.get("VEHICLECHAIN_ADMIN_TOKEN"):
        print("Local mechanic authorization token: " + app.config["ADMIN_TOKEN"])
    app.run(
        host="127.0.0.1",
        port=int(os.environ.get("VEHICLECHAIN_NODE_PORT", "5001")),
        debug=False,
        use_reloader=False,
    )

