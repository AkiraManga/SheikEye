
import json
import re
from pathlib import Path
from hashing import calculate_hashes

DATA_DIR = Path(__file__).parent / "data"

DATABASE_PATH = DATA_DIR / "checksums.json"
MALICIOUS_PATH = DATA_DIR / "malicious_hashes.json"


def load_json(path: Path) -> dict:
    """Load a JSON database."""

    with path.open("r", encoding="utf-8") as file:
        return json.load(file)


def verify_file(
    file_path: str,
    expected_sha256: str | None = None,
    show_progress: bool = False
) -> dict:

    if expected_sha256 is not None:
        expected_sha256 = expected_sha256.strip().lower()

        if not re.fullmatch(r"[a-f0-9]{64}", expected_sha256):
            raise ValueError("Invalid SHA-256 checksum")

    hashes = calculate_hashes(
    file_path,
    show_progress=show_progress
)

    database = load_json(DATABASE_PATH)
    malicious_database = load_json(MALICIOUS_PATH)

    # Check reported malicious hashes first.
    for entry in malicious_database["malicious_files"]:
        if hashes["sha256"] == entry["sha256"].lower():
            return {
                "status": "MALICIOUS",
                "filename": entry["filename"],
                "description": entry["description"],
                "source": entry["source"],
                **hashes
            }

    # Check user-provided reference checksum.
    if expected_sha256 is not None:
        return {
            "status": (
                "MATCH"
                if hashes["sha256"] == expected_sha256
                else "MISMATCH"
            ),
            "source": "User-provided checksum",
            "expected_sha256": expected_sha256,
            **hashes
        }

    # Check known reference checksums.
    for software in database.values():
        for version, variants in software["versions"].items():
            for variant, reference in variants.items():

                if hashes["sha256"] == reference["sha256"].lower():
                    return {
                        "status": "MATCH",
                        "software": software["name"],
                        "version": version,
                        "variant": variant,
                        "source": software["source"],
                        **hashes
                    }

    return {
        "status": "UNKNOWN",
        **hashes
    }
