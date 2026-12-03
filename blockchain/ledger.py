from datetime import datetime, timezone
import json
import threading

from .database import db_session
from .security import hash_json

# Each extra hexadecimal zero makes mining about 16 times slower. Keep the
# configurable range practical for this classroom demonstration.
MIN_DIFFICULTY = 1
MAX_DIFFICULTY = 4
DIFFICULTY_ERROR = (
    f"difficulty must be an integer from {MIN_DIFFICULTY} to {MAX_DIFFICULTY}"
)


class Blockchain:
    def __init__(self, db_path, difficulty=2):
        self.db_path = str(db_path)

        # Settings from an environment variable arrive as text, so convert text to a number.
        if isinstance(difficulty, bool):
            raise ValueError(DIFFICULTY_ERROR)
        if isinstance(difficulty, str):
            try:
                difficulty = int(difficulty)
            except ValueError as exc:
                raise ValueError(DIFFICULTY_ERROR) from exc
        elif not isinstance(difficulty, int):
            raise ValueError(DIFFICULTY_ERROR)

        if difficulty < MIN_DIFFICULTY or difficulty > MAX_DIFFICULTY:
            raise ValueError(DIFFICULTY_ERROR)
        self.difficulty = difficulty
        self._lock = threading.Lock()
        self._ensure_genesis()

    def _ensure_genesis(self):
        with db_session(self.db_path) as connection:
            row = connection.execute(
                "SELECT COUNT(*) AS count FROM blocks"
            ).fetchone()
            if row["count"] == 0:
                block = {
                    "index": 0,
                    "timestamp": "genesis",
                    "transactions": [{"type": "genesis", "message": "VehicleChain"}],
                    "nonce": 0,
                    "previous_hash": "0" * 64,
                }
                block["hash"] = self.hash_block(block)
                self._insert_block(connection, block)

    @staticmethod
    def hash_block(block):
        # A block's own hash cannot be included in the data used to make it.
        block_contents = {}
        for key, value in block.items():
            if key != "hash":
                block_contents[key] = value
        return hash_json(block_contents)

    def get_chain(self, connection=None):
        query = """
            SELECT block_index, timestamp, transactions_json, nonce,
                   previous_hash, block_hash
            FROM blocks ORDER BY block_index
        """
        if connection is not None:
            rows = connection.execute(query).fetchall()
        else:
            with db_session(self.db_path) as own_connection:
                rows = own_connection.execute(query).fetchall()
        chain = []
        for row in rows:
            block = {
                "index": row["block_index"],
                "timestamp": row["timestamp"],
                "transactions": json.loads(row["transactions_json"]),
                "nonce": row["nonce"],
                "previous_hash": row["previous_hash"],
                "hash": row["block_hash"],
            }
            chain.append(block)
        return chain

    @staticmethod
    def _insert_block(connection, block):
        connection.execute(
            """
            INSERT INTO blocks
                (block_index, timestamp, transactions_json, nonce, previous_hash, block_hash)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                block["index"],
                block["timestamp"],
                json.dumps(block["transactions"], sort_keys=True, separators=(",", ":"), ensure_ascii=False),
                block["nonce"],
                block["previous_hash"],
                block["hash"],
            ),
        )

    def valid_proof(self, transactions, previous_hash, nonce):
        # Mining changes the nonce until the hash starts with enough zeroes.
        proof = hash_json(
            {
                "transactions": transactions,
                "previous_hash": previous_hash,
                "nonce": nonce,
            }
        )
        return proof.startswith("0" * self.difficulty)

    def verify_chain(self, chain=None):
        chain = self.get_chain() if chain is None else chain
        if not chain:
            return False

        # The first block has fixed values and does not use proof of work.
        genesis = chain[0]
        if (
            genesis.get("index") != 0
            or genesis.get("previous_hash") != "0" * 64
            or genesis.get("hash") != self.hash_block(genesis)
        ):
            return False

        # Check each later block against the block immediately before it.
        for index in range(1, len(chain)):
            block = chain[index]
            previous_block = chain[index - 1]

            if block.get("index") != index:
                return False
            if block.get("previous_hash") != previous_block.get("hash"):
                return False
            if block.get("hash") != self.hash_block(block):
                return False
            proof_is_valid = self.valid_proof(
                block.get("transactions", []),
                block.get("previous_hash", ""),
                block.get("nonce"),
            )
            if not proof_is_valid:
                return False
        return True

    def add_transaction(self, transaction, connection=None):
        # Do not let two requests add blocks at the same time in this process.
        with self._lock:
            if connection is None:
                with db_session(self.db_path) as own_connection:
                    return self._append_transaction(transaction, own_connection)
            return self._append_transaction(transaction, connection)

    def _append_transaction(self, transaction, connection):
        chain = self.get_chain(connection)
        # Stop if someone changed a stored block or its link to the chain.
        if not self.verify_chain(chain):
            raise ValueError("The existing blockchain failed integrity validation")

        previous_hash = chain[-1]["hash"]
        nonce = 0
        # Try nonce values until this transaction meets the difficulty setting.
        while not self.valid_proof([transaction], previous_hash, nonce):
            nonce += 1

        block = {
            "index": len(chain),
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "transactions": [transaction],
            "nonce": nonce,
            "previous_hash": previous_hash,
        }
        block["hash"] = self.hash_block(block)
        # The same database transaction stores both the record and its block.
        self._insert_block(connection, block)
        return block

