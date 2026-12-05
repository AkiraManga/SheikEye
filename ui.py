
import os
import sys

USE_COLOR = sys.stdout.isatty() and "NO_COLOR" not in os.environ

RED = "\033[91m" if USE_COLOR else ""
GREEN = "\033[92m" if USE_COLOR else ""
YELLOW = "\033[93m" if USE_COLOR else ""
CYAN = "\033[96m" if USE_COLOR else ""
BOLD = "\033[1m" if USE_COLOR else ""
RESET = "\033[0m" if USE_COLOR else ""

LOGO = r"""
          |   |   |
        \ |   |   | /
         ___________
       /             \
      <      (@)      >
       \_____________/
             \ /
              V

   S H E I K E Y E
"""


def print_banner(version):
    print(f"{RED}{BOLD}{LOGO}{RESET}")
    print("   See beyond the binary.")
    print(f"   Version {version}")
    print("=" * 60)


def print_section(title):
    print(f"\n{CYAN}{BOLD}[ {title} ]{RESET}")
    print("-" * 60)


def print_status(status):
    colors = {
        "MATCH": GREEN,
        "HEADER_TOC_MATCH": GREEN,
        "PASS": GREEN,
        "FAIL": RED,
        "MALICIOUS": RED,
        "MISMATCH": RED,
        "INVALID": RED,
        "UNKNOWN": YELLOW,
        "UNSUPPORTED": YELLOW
    }

    color = colors.get(status, RESET)

    return f"{color}{BOLD}[{status}]{RESET}"


def print_result(result):
    for key, value in result.items():
        if key == "status":
            continue

        if isinstance(value, dict):
            for check, passed in value.items():
                status = "PASS" if passed else "FAIL"
                label = check.replace("_", " ").capitalize()

                print(f"  {print_status(status)} {label}")

        else:
            label = key.replace("_", " ").title()
            print(f"{label}: {value}")

    print(f"\nSTATUS: {print_status(result['status'])}")


def print_warning():
    print("\n" + "=" * 60)
    print(
        f"{YELLOW}Integrity checks do not guarantee "
        f"file safety.{RESET}"
    )
