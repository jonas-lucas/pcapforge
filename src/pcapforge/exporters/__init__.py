"""Output exporters with default secret masking."""

from __future__ import annotations

import json
from typing import Any

from pcapforge.core.contracts import AnalysisResult


def export_text(result: AnalysisResult, reveal_secrets: bool = False) -> str:
    """Render analysis result as human-readable console text."""
    lines: list[str] = [
        f"PCAP: {result.pcap_path}",
        f"Modules: {', '.join(result.modules_executed) or '<none>'}",
        f"Findings: {len(result.findings)} | Artifacts: {len(result.artifacts)} "
        f"| Errors: {len(result.errors)}",
    ]

    if result.findings:
        lines.append("\n[Findings]")
        for finding in result.findings:
            secret = finding.render_secret(reveal_secrets=reveal_secrets)
            secret_part = f" | secret={secret}" if secret is not None else ""
            lines.append(
                f"- ({finding.module_slug}) [{finding.category}] {finding.summary}{secret_part}"
            )

    if result.artifacts:
        lines.append("\n[Artifacts]")
        for artifact in result.artifacts:
            lines.append(f"- ({artifact.module_slug}) {artifact.name}={artifact.value}")

    if result.errors:
        lines.append("\n[Errors]")
        for err in result.errors:
            lines.append(f"- ({err.module_slug}) {err.error_type}: {err.message}")

    return "\n".join(lines)


def export_json(result: AnalysisResult, reveal_secrets: bool = False) -> str:
    """Render analysis result as JSON."""
    payload: dict[str, Any] = {
        "pcap_path": result.pcap_path,
        "modules_executed": result.modules_executed,
        "findings": [
            {
                "module_slug": f.module_slug,
                "category": f.category,
                "summary": f.summary,
                "secret": f.render_secret(reveal_secrets=reveal_secrets),
                "metadata": f.metadata,
            }
            for f in result.findings
        ],
        "artifacts": [
            {
                "module_slug": a.module_slug,
                "kind": a.kind,
                "name": a.name,
                "value": a.value,
            }
            for a in result.artifacts
        ],
        "errors": [
            {
                "module_slug": e.module_slug,
                "packet_index": e.packet_index,
                "error_type": e.error_type,
                "message": e.message,
            }
            for e in result.errors
        ],
    }
    return json.dumps(payload, indent=2)


def export_markdown(result: AnalysisResult, reveal_secrets: bool = False) -> str:
    """Render analysis result as Markdown."""
    lines: list[str] = [
        "# pcapforge Report",
        "",
        f"- **PCAP:** `{result.pcap_path}`",
        f"- **Modules:** `{', '.join(result.modules_executed) or 'none'}`",
        "",
        "## Findings",
    ]
    if not result.findings:
        lines.append("_No findings._")
    else:
        for finding in result.findings:
            secret = finding.render_secret(reveal_secrets=reveal_secrets)
            secret_part = f" (`{secret}`)" if secret is not None else ""
            lines.append(
                f"- **{finding.module_slug}** [{finding.category}]: {finding.summary}{secret_part}"
            )

    if result.errors:
        lines.extend(["", "## Errors"])
        for err in result.errors:
            lines.append(f"- **{err.module_slug}** `{err.error_type}`: {err.message}")

    return "\n".join(lines)
