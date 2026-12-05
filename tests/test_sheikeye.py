
import unittest
import hashlib
import tempfile
from pathlib import Path
from unittest.mock import patch

from hashing import calculate_hashes
from verifier import verify_file
from nup import inspect_nup


class TestSheikEye(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)

        self.file = Path(self.temp_dir.name) / "sample.txt"
        self.file.write_bytes(b"abc")

        self.sha256 = hashlib.sha256(b"abc").hexdigest()
        self.md5 = hashlib.md5(b"abc").hexdigest()

    def test_sha256(self):
        result = calculate_hashes(str(self.file))
        self.assertEqual(result["sha256"], self.sha256)

    def test_md5(self):
        result = calculate_hashes(str(self.file))
        self.assertEqual(result["md5"], self.md5)

    def test_reference_match(self):
        result = verify_file(str(self.file), self.sha256)
        self.assertEqual(result["status"], "MATCH")

    def test_reference_mismatch(self):
        result = verify_file(str(self.file), "0" * 64)
        self.assertEqual(result["status"], "MISMATCH")

    def test_invalid_checksum(self):
        with self.assertRaises(ValueError):
            verify_file(str(self.file), "invalid")

    def test_unknown_file(self):
        result = verify_file(str(self.file))
        self.assertEqual(result["status"], "UNKNOWN")

    def test_missing_file(self):
        missing = Path(self.temp_dir.name) / "missing.exe"

        with self.assertRaises(FileNotFoundError):
            calculate_hashes(str(missing))

    def test_invalid_nup(self):
        result = inspect_nup(str(self.file))
        self.assertEqual(result["status"], "INVALID")

    def test_malicious_hash(self):
        fake_hashes = {
            "sha256": "a" * 64,
            "md5": "0" * 32
        }

        fake_database = {
            "malicious_files": [
                {
                    "filename": "simulated.exe",
                    "sha256": "a" * 64,
                    "description": "Simulated malicious file",
                    "source": "Unit test"
                }
            ]
        }

        with patch(
            "verifier.calculate_hashes",
            return_value=fake_hashes
        ), patch(
            "verifier.load_json",
            side_effect=[{}, fake_database]
        ):
            result = verify_file("simulated.exe")

        self.assertEqual(result["status"], "MALICIOUS")


if __name__ == "__main__":
    unittest.main()
