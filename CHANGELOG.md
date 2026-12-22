# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-22

### Added
- Core + Plugin Registry architecture (`core/contracts.py`, `core/engine.py`, `core/registry.py`, `core/reader.py`).
- Fault isolation in `ForensicEngine` so malformed frames or module exceptions are recorded as `DiagnosticError` without crashing other modules.
- Default secret masking in `Finding.render_secret()` and `exporters/` (`text`, `json`, `markdown`), with explicit `--reveal-secrets` opt-in.
- CLI entrypoint `pcapforge` (`--list-modules`, `--module`, `--format`, `--reveal-secrets`, `--version`).
- First Root-me dissector module `telnet_creds` (`src/pcapforge/modules/telnet_creds/`) with IAC stripping and line-editing normalization.
- Synthetic PCAP fixture `tests/fixtures/telnet_creds_basic.pcap` and TDD test suite (`tests/test_engine_isolation.py`, `tests/test_telnet_creds.py`).
- Initial architecture decision record `docs/adr/0001-core-plugin-architecture.md`.
