from contextlib import contextmanager
from pathlib import Path
import sqlite3


def connect(db_path):
    # Use rows that can be read by column name, such as row["vin"].
    connection = sqlite3.connect(str(db_path), timeout=10)
    connection.row_factory = sqlite3.Row
    # SQLite leaves foreign key checks off unless this is enabled per connection.
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


@contextmanager
def db_session(db_path):
    # Save changes when the block finishes normally. Undo them if it raises an error.
    connection = connect(db_path)
    try:
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def init_db(db_path):
    # Create the parent folder so the SQLite file can be created there.
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    # IF NOT EXISTS lets the app start again without deleting previous data.
    with db_session(db_path) as connection:
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS vehicles (
                vin TEXT PRIMARY KEY,
                make TEXT NOT NULL DEFAULT '',
                model TEXT NOT NULL DEFAULT '',
                year INTEGER,
                registered_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS mechanics (
                public_key TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                authorized INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS service_records (
                record_id TEXT PRIMARY KEY,
                vin TEXT NOT NULL REFERENCES vehicles(vin),
                service_date TEXT NOT NULL,
                odometer_km INTEGER NOT NULL CHECK (odometer_km >= 0),
                description TEXT NOT NULL,
                mechanic_name TEXT NOT NULL,
                mechanic_public_key TEXT NOT NULL,
                signature TEXT NOT NULL,
                odometer_rollback INTEGER NOT NULL DEFAULT 0,
                record_hash TEXT NOT NULL,
                submitted_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS service_records_vin_date
                ON service_records(vin, service_date, submitted_at);

            CREATE TABLE IF NOT EXISTS blocks (
                block_index INTEGER PRIMARY KEY,
                timestamp TEXT NOT NULL,
                transactions_json TEXT NOT NULL,
                nonce INTEGER NOT NULL,
                previous_hash TEXT NOT NULL,
                block_hash TEXT NOT NULL
            );
            """
        )

