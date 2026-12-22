# ADR 0001: Core + Plugin Registry Architecture

- **Status:** Accepted
- **Date:** 2026-12-22

## Context
`pcapforge` needs to support multiple independent Root-me forensic/network dissector challenges (starting with `telnet_creds` and expanding to `SMB`, `Kerberos`, etc.) without coupling protocol-specific logic to CLI parsing, PCAP reading, or output formatting.

## Decision
1. **Core + Plugin Registry:**
   - `core/contracts.py` defines `DissectorModule`, `PacketRecord`, `Finding`, `Artifact`, `DiagnosticError`, and `AnalysisResult`.
   - `core/reader.py` normalizes PCAP/PCAPNG files (via Scapy) into `PacketRecord` objects.
   - `core/registry.py` registers and resolves modules by `slug`.
   - `core/engine.py` orchestrates module execution.
2. **Fault Isolation:**
   - Each module runs inside a `try/except` boundary in `ForensicEngine.run_packets` so an unexpected error in one module records a `DiagnosticError` without crashing other modules.
3. **Secret Masking by Default:**
   - `Finding.render_secret(reveal_secrets=False)` masks reconstructed credentials/hashes/tickets by default across all exporters (`text`, `json`, `markdown`), requiring explicit `--reveal-secrets` opt-in.

## Consequences
- New Root-me modules can be added under `src/pcapforge/modules/<slug>/` without modifying `cli.py`, `reader.py`, or `exporters/`.
- Modules must never import each other; shared helpers belong in `core/`.
