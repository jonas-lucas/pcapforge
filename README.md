# PCAPForge

[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Code Style](https://img.shields.io/badge/code%20style-Ruff-D7FF64?logo=ruff&logoColor=black)](https://docs.astral.sh/ruff/)
[![License](https://img.shields.io/github/license/jonas-lucas/pcapforge)](https://github.com/jonas-lucas/pcapforge/blob/main/LICENSE)
[![CI](https://github.com/jonas-lucas/pcapforge/actions/workflows/ci.yml/badge.svg)](https://github.com/jonas-lucas/pcapforge/actions/workflows/ci.yml)
![Repo Size](https://img.shields.io/github/repo-size/jonas-lucas/pcapforge)
![Last Commit](https://img.shields.io/github/last-commit/jonas-lucas/pcapforge)


Modular PCAP forensics and Root-me challenge dissector framework.

## Installation

```bash
python -m venv .venv
.venv\Scripts\python.exe -m pip install -e ".[dev]"
```

## Usage

```bash
# List available Root-me modules
pcapforge --list-modules

# Analyze a PCAP with secret masking enabled (default)
pcapforge tests/fixtures/telnet_creds_basic.pcap -m telnet_creds

# Reveal reconstructed secrets explicitly
pcapforge tests/fixtures/telnet_creds_basic.pcap -m telnet_creds --reveal-secrets

# Export as JSON or Markdown
pcapforge tests/fixtures/telnet_creds_basic.pcap -f json
pcapforge tests/fixtures/telnet_creds_basic.pcap -f markdown
```

## Supported Modules

| Slug | ID | Protocols | Description |
| :--- | :--- | :--- | :--- |
| `telnet_creds` | `rootme-telnet-creds` | `TCP`, `TELNET` | Reconstructs cleartext Telnet login/password pairs |

## Development & Quality Gates

```bash
ruff check .
ruff format --check .
mypy src
pytest -q
```

---

### Author

[Jonas Lima](https://github.com/jonas-lucas)
