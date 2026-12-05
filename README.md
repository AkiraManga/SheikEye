
# SheikEye

> See beyond the binary.

![Python](https://img.shields.io/badge/Python-3.10%2B-blue)
![License](https://img.shields.io/badge/License-MIT-green)
![Dependencies](https://img.shields.io/badge/Dependencies-None-brightgreen)
![Version](https://img.shields.io/badge/Version-0.1.0-orange)
![CI](https://github.com/AkiraManga/SheikEye/actions/workflows/tests.yml/badge.svg)

## Overview

SheikEye is a lightweight, open-source command-line tool
for file integrity verification and binary inspection.

Originally developed to investigate the integrity of
Longshot Launcher and NUP packages, SheikEye combines
cryptographic hashing, reference checksum comparison,
known malicious hash matching and structural analysis
in a single offline utility.

## Features

- SHA-256 and MD5 calculation in a single pass.
- Automatic reference checksum matching.
- Longshot Launcher identification.
- Reported malicious hash detection.
- NUP header and Table of Contents inspection.
- Custom SHA-256 reference verification.
- Memory-efficient processing of large files.
- Real-time progress, processing speed and ETA.
- Color-coded command-line interface.
- No external Python dependencies.
- Offline operation.

## Requirements

- Python 3.10 or later.
- Windows, Linux or macOS.
- No administrator privileges required for accessible files.
- No additional Python packages required.

WSL is not required on Windows.

## Installation

Clone the repository:

```bash
git clone https://github.com/AkiraManga/SheikEye.git
cd SheikEye
```

## Usage

### Display help

```bash
python sheikeye.py --help
```

### Verify a file

```bash
python sheikeye.py verify launcher.exe
```

### Verify a NUP package

```bash
python sheikeye.py verify package.nup
```

This command calculates the file hashes, searches the
reference databases and performs NUP structural inspection.

### Inspect NUP structure only

```bash
python sheikeye.py inspect package.nup
```

### Compare a custom SHA-256 checksum

```bash
python sheikeye.py verify file.bin --sha256 YOUR_SHA256
```

Replace YOUR_SHA256 with a valid 64-character hexadecimal
SHA-256 checksum obtained from a trusted source.

### Windows PowerShell

```powershell
py sheikeye.py verify "C:\path\to\file.exe"
```

### Linux and macOS

```bash
python3 sheikeye.py verify "/path/to/file"
```

## Verification Results

| Status | Description |
|---|---|
| MATCH | SHA-256 matches a reference checksum |
| MISMATCH | SHA-256 differs from the provided reference |
| UNKNOWN | No matching reference was found |
| MALICIOUS | Matches a reported malicious hash |
| HEADER_TOC_MATCH | Implemented NUP header and TOC checks passed |
| INVALID | NUP structural or integrity checks failed |
| UNSUPPORTED | Unsupported NUP header version |

A matching checksum does not guarantee that a file
is safe, authentic or legally obtained.

## NUP Inspection

SheikEye performs the following checks:

- Magic bytes.
- Header size and version.
- Declared and actual file size.
- Table of Contents offset and boundaries.
- Blob alignment.
- Package count.
- Flags and reserved bytes.
- TOC magic bytes and package count.
- TOC SHA-256 integrity.

The inspection does not extract, decrypt or execute
package contents.

It does not validate every individual payload.

## Project Structure

```text
SheikEye/
├── .github/
│   └── workflows/
│       └── tests.yml
├── data/
│   ├── checksums.json
│   └── malicious_hashes.json
├── tests/
│   ├── test_nup.py
│   └── test_sheikeye.py
├── hashing.py
├── nup.py
├── sheikeye.py
├── ui.py
├── verifier.py
├── .gitignore
├── LICENSE
└── README.md
```

## Testing

SheikEye includes 15 automated unit tests covering
hash calculation, reference matching, simulated malicious
hashes and synthetic NUP structural validation.

Run the test suite:

```bash
python -m unittest discover -s tests -v
```

The tests do not require copyrighted game files
or actual malware samples.

GitHub Actions is configured to run the test suite
across Windows, Linux and macOS.

## Security and Limitations

SheikEye is a file integrity verification utility,
not an antivirus or malware analysis sandbox.

Malicious hash detection relies on the available
reference database and cannot detect unknown malware
or modified samples with different hashes.

MD5 is included for legacy identification purposes.
SHA-256 is used for reference matching.

Reference checksums may be unofficial and should
not be considered proof of authenticity.

## Contributing

Contributions are welcome.

Potential areas of contribution include:

- Documented reference checksums.
- Additional file format support.
- Performance improvements.
- Additional test cases.
- Documentation improvements.
- Bug fixes.

Please do not submit copyrighted game files,
malware samples or encryption keys.

## Legal Disclaimer

SheikEye is an independent open-source utility intended
for file integrity verification, cybersecurity research
and educational purposes.

This project does not distribute copyrighted game files,
ROMs, encryption keys or DRM circumvention tools.

Users are responsible for ensuring that they have the
legal right to possess and use the files they analyze.

SheikEye is not affiliated with or endorsed by Nintendo
or the developers of Longshot Launcher.

## License

Distributed under the MIT License.
See LICENSE for more information.
