
import hashlib
import struct
import tempfile
import unittest
from pathlib import Path

from nup import inspect_nup


class TestNup(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)

        self.file = Path(self.temp_dir.name) / "sample.nup"

        self.create_test_nup()

    def create_test_nup(self):
        """Create a synthetic NUP header and TOC for testing."""

        header = bytearray(128)

        toc = b"TOC\x01" + struct.pack("<I", 1) + bytes(40)
        blob = bytes(16)

        toc_offset = 128
        toc_size = len(toc)
        blob_offset = toc_offset + toc_size
        file_size = blob_offset + len(blob)

        header[:4] = b"NUP\x01"

        struct.pack_into("<HH", header, 4, 128, 1)
        struct.pack_into("<QQ", header, 8, toc_offset, toc_size)

        header[24:56] = hashlib.sha256(toc).digest()

        struct.pack_into(
            "<QQ", header, 56, blob_offset, file_size
        )

        struct.pack_into("<II", header, 72, 1, 0)

        self.file.write_bytes(header + toc + blob)

    def test_valid_header_and_toc(self):
        result = inspect_nup(str(self.file))

        self.assertEqual(
            result["status"], "HEADER_TOC_MATCH"
        )

        self.assertTrue(all(result["checks"].values()))

    def test_corrupted_magic(self):
        data = bytearray(self.file.read_bytes())
        data[0:4] = b"FAKE"
        self.file.write_bytes(data)

        result = inspect_nup(str(self.file))

        self.assertEqual(result["status"], "INVALID")

    def test_corrupted_toc(self):
        data = bytearray(self.file.read_bytes())
        data[140] ^= 0xFF
        self.file.write_bytes(data)

        result = inspect_nup(str(self.file))

        self.assertEqual(result["status"], "INVALID")
        self.assertFalse(result["checks"]["toc_integrity"])

    def test_truncated_file(self):
        data = self.file.read_bytes()
        self.file.write_bytes(data[:-10])

        result = inspect_nup(str(self.file))

        self.assertEqual(result["status"], "INVALID")

    def test_empty_file(self):
        self.file.write_bytes(b"")

        result = inspect_nup(str(self.file))

        self.assertEqual(result["status"], "INVALID")

    def test_unsupported_version(self):
        data = bytearray(self.file.read_bytes())

        struct.pack_into("<H", data, 6, 99)

        self.file.write_bytes(data)

        result = inspect_nup(str(self.file))

        self.assertEqual(result["status"], "UNSUPPORTED")


if __name__ == "__main__":
    unittest.main()
