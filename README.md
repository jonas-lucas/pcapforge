# pcapforge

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
