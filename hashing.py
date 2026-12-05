
import hashlib
import sys
import time
from pathlib import Path

CHUNK_SIZE = 8 * 1024 * 1024


def print_progress(processed, total, start_time):
    """Display hashing progress, speed and estimated time."""

    elapsed = time.monotonic() - start_time

    percentage = processed / total * 100 if total else 100
    speed = processed / elapsed if elapsed > 0 else 0
    eta = (total - processed) / speed if speed > 0 else 0
    minutes, seconds = divmod(max(0, int(eta)), 60)
    eta_formatted = f"{minutes:02d}:{seconds:02d}"

    bar_length = 30
    filled = int(bar_length * percentage / 100)

    bar = "#" * filled + "-" * (bar_length - filled)

    print(
        f"\r[{bar}] {percentage:6.2f}% | "
        f"{processed / 1024**3:.2f}/"
        f"{total / 1024**3:.2f} GiB | "
        f"{speed / 1024**2:.1f} MiB/s | "
        f"ETA: {eta_formatted}",
        end="",
        flush=True,
        file=sys.stderr
    )


def calculate_hashes(
    file_path: str,
    show_progress: bool = False
) -> dict[str, str]:
    """Calculate SHA-256 and MD5 in a single pass."""

    path = Path(file_path)

    if not path.is_file():
        raise FileNotFoundError(f"File not found: {path}")

    total_size = path.stat().st_size
    processed = 0

    sha256 = hashlib.sha256()
    md5 = hashlib.md5(usedforsecurity=False)

    start_time = time.monotonic()
    last_update = start_time

    show_progress = show_progress and sys.stderr.isatty()

    with path.open("rb") as file:
        while chunk := file.read(CHUNK_SIZE):
            sha256.update(chunk)
            md5.update(chunk)

            processed += len(chunk)

            now = time.monotonic()

            if show_progress and now - last_update >= 0.1:
                print_progress(
                    processed,
                    total_size,
                    start_time
                )
                last_update = now

    if show_progress:
        print_progress(processed, total_size, start_time)
        print(file=sys.stderr)

        elapsed = time.monotonic() - start_time
        print(f"Completed in {elapsed:.2f} seconds.\n",
              file=sys.stderr)

    return {
        "sha256": sha256.hexdigest(),
        "md5": md5.hexdigest()
    }
