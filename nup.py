
import hashlib
import os
import struct
from pathlib import Path

NUP_MAGIC = b"NUP\x01"
HEADER_SIZE = 128
CHUNK_SIZE = 8 * 1024 * 1024


def inspect_nup(file_path: str) -> dict:
    """Validate the NUP v1 header and TOC checksum."""

    path = Path(file_path)

    with path.open("rb") as file:
        actual_size = os.fstat(file.fileno()).st_size
        header = file.read(HEADER_SIZE)

        if len(header) != HEADER_SIZE:
            return {
                "status": "INVALID",
                "error": "Incomplete NUP header"
            }

        if header[:4] != NUP_MAGIC:
            return {
                "status": "INVALID",
                "error": "Invalid NUP magic bytes"
            }

        header_size, version = struct.unpack_from("<HH", header, 4)
        toc_offset, toc_size = struct.unpack_from("<QQ", header, 8)
        expected_toc_hash = header[24:56].hex()
        blob_offset, declared_size = struct.unpack_from("<QQ", header, 56)
        package_count, flags = struct.unpack_from("<II", header, 72)

        if version != 1:
            return {
                "status": "UNSUPPORTED",
                "error": "Unsupported header version"
            }

        checks = {
            "magic_bytes": True,
            "header_size": header_size == HEADER_SIZE,
            "file_size": declared_size == actual_size,
            "toc_offset": toc_offset == header_size,
            "toc_bounds": (
                toc_size >= 48
                and HEADER_SIZE <= toc_offset
                and toc_offset + toc_size <= blob_offset
                and blob_offset <= actual_size
            ),
            "blob_alignment": blob_offset % 16 == 0,
            "package_count": package_count >= 1,
            "flags": flags == 0,
            "reserved_bytes": not any(header[96:128])
        }

        result = {
            "format": "NUP",
            "header_version": version,
            "file_size": actual_size,
            "declared_size": declared_size,
            "toc_offset": toc_offset,
            "toc_size": toc_size,
            "package_count": package_count,
            "checks": checks
        }

        if not all(checks.values()):
            result["status"] = "INVALID"
            return result

        # Validate the TOC header.
        file.seek(toc_offset)
        toc_header = file.read(8)

        checks["toc_magic"] = toc_header[:4] == b"TOC\x01"
        checks["toc_package_count"] = (
            len(toc_header) == 8
            and int.from_bytes(toc_header[4:8], "little")
            == package_count
        )

        # Calculate the TOC SHA-256 without loading it into RAM.
        file.seek(toc_offset)
        sha256 = hashlib.sha256()
        remaining = toc_size

        while remaining > 0:
            chunk = file.read(min(CHUNK_SIZE, remaining))

            if not chunk:
                result["status"] = "INVALID"
                result["error"] = "Unexpected end of file"
                return result

            sha256.update(chunk)
            remaining -= len(chunk)

        calculated_toc_hash = sha256.hexdigest()

        checks["toc_integrity"] = (
            calculated_toc_hash == expected_toc_hash
        )

        result["expected_toc_sha256"] = expected_toc_hash
        result["calculated_toc_sha256"] = calculated_toc_hash
        result["status"] = (
            "HEADER_TOC_MATCH" if all(checks.values()) else "INVALID"
        )

        return result
