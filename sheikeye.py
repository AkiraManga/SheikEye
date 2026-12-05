
import argparse
import sys
from pathlib import Path

from verifier import verify_file
from nup import inspect_nup

from ui import (
    print_banner,
    print_section,
    print_result,
    print_warning,
    RED,
    RESET
)

VERSION = "0.1.0"


def main():
    parser = argparse.ArgumentParser(
        prog="SheikEye",
        description="File integrity and NUP verification tool."
    )

    parser.add_argument(
        "--version",
        action="version",
        version=f"SheikEye {VERSION}"
    )

    subparsers = parser.add_subparsers(
        dest="command",
        required=True
    )

    verify_parser = subparsers.add_parser(
        "verify",
        help="Verify file integrity"
    )

    verify_parser.add_argument("file")

    verify_parser.add_argument(
        "--sha256",
        help="Custom reference SHA-256"
    )

    inspect_parser = subparsers.add_parser(
        "inspect",
        help="Inspect NUP header and TOC"
    )

    inspect_parser.add_argument("file")

    args = parser.parse_args()

    print_banner(VERSION)

    try:
        path = Path(args.file)

        if not path.is_file():
            raise FileNotFoundError(f"File not found: {path}")

        size = path.stat().st_size

        print_section("FILE INFORMATION")

        print(f"Name: {path.name}")
        print(f"Size: {size:,} bytes")
        print(f"Size (GiB): {size / 1024**3:.2f}")

        if args.command == "verify":

            print_section("HASH ANALYSIS")

            print("Calculating SHA-256 and MD5...\n")

            result = verify_file(
                str(path),
                expected_sha256=args.sha256,
                show_progress=True
            )

            print_section("VERIFICATION RESULTS")

            print_result(result)

            if result["status"] == "MALICIOUS":
                print_warning()
                return 2

            if path.suffix.lower() == ".nup":

                print_section("NUP STRUCTURAL INSPECTION")

                nup_result = inspect_nup(str(path))

                print_result(nup_result)

                if nup_result["status"] != "HEADER_TOC_MATCH":
                    print_warning()
                    return 1

        elif args.command == "inspect":

            print_section("NUP STRUCTURAL INSPECTION")

            result = inspect_nup(str(path))

            print_result(result)

        print_warning()

        if result["status"] in (
            "MATCH",
            "HEADER_TOC_MATCH"
        ):
            return 0

        return 1

    except (OSError, ValueError) as error:

        print(
            f"{RED}[ERROR] {error}{RESET}",
            file=sys.stderr
        )

        return 3


if __name__ == "__main__":
    sys.exit(main())
