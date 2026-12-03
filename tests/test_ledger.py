import tempfile
import unittest
from pathlib import Path

from blockchain.database import init_db
from blockchain.ledger import Blockchain


class BlockchainDifficultyTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_invalid_difficulty_values_are_rejected_before_database_setup(self):
        invalid_values = (0, -1, 5, 1.5, True, "not-an-integer")
        for index, difficulty in enumerate(invalid_values):
            with self.subTest(difficulty=difficulty):
                database_path = self.root / f"invalid-{index}.sqlite3"
                with self.assertRaisesRegex(ValueError, "difficulty"):
                    Blockchain(database_path, difficulty=difficulty)
                self.assertFalse(database_path.exists())

    def test_supported_difficulty_boundaries_initialize_a_chain(self):
        for difficulty in (1, 4):
            with self.subTest(difficulty=difficulty):
                database_path = self.root / f"valid-{difficulty}.sqlite3"
                init_db(database_path)
                chain = Blockchain(database_path, difficulty=difficulty)
                self.assertEqual(chain.difficulty, difficulty)
                self.assertTrue(chain.verify_chain())


if __name__ == "__main__":
    unittest.main()
