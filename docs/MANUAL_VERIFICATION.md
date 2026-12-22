# Manual Verification Routine — `pcapforge`

Quick smoke-test and post-release checklist for human review before approving a release or a new Root-me module.

## Quick Acceptance Criteria
- Clean repository (no `.venv/`, caches, or captures containing sensitive data committed).
- `ruff check .`, `ruff format --check .`, `mypy src`, and `pytest -v` pass with zero failures.
- CLI works end-to-end (`list-modules`, `inspect`, execution against a fixture and/or lab capture).
- Secrets are masked by default and only revealed with an explicit flag.
- GitHub Actions workflow is green in a clean environment.

## 1. Repository Integrity & Documentation

```powershell
git status
git log -n 5
```

Manually check:

* `pyproject.toml` (SemVer version matches the release scope).
* `CHANGELOG.md`, `README.md`, and `docs/adr/` reflect the changes.

## 2. Quality Gates & Tests (inside `.venv`)

```powershell
ruff check .
ruff format --check .
mypy src
pytest -v
```

## 3. End-to-End CLI Smoke Test

Replace `<fixture.pcap>` with the module fixture (e.g., `tests/fixtures/telnet_sample.pcap`) or a synthetic lab capture.

```powershell
pcapforge --list-modules
pcapforge <fixture.pcap> -m telnet_creds
pcapforge <fixture.pcap> -m telnet_creds --reveal-secrets
pcapforge <fixture.pcap> -f json
pcapforge <fixture.pcap> -f markdown
```

## 4. Security Audit & Fault Isolation

* Confirm that passwords, hashes, and tickets are masked in default output (`console` and `markdown`) and only appear in cleartext with `--reveal-secrets`.
* Review generated JSON/Markdown reports to ensure no unintended local paths or raw dumps are leaked.
* If a malformed fixture is present, verify the error is logged as a diagnostic without aborting the remaining modules.

## 5. GitHub Actions Verification

1. Open the **Actions** tab of the repository on GitHub.
2. Check the latest run on `main` or the `vX.Y.Z` tag.
3. Confirm **Lint**, **Typecheck** & **TDD Tests** and the release/docs guards pass without relying on your local `.venv`.