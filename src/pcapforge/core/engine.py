"""Core orchestration engine with fault isolation."""

from __future__ import annotations

from pathlib import Path

from pcapforge.core.contracts import AnalysisResult, DiagnosticError, DissectorModule, PacketRecord
from pcapforge.core.reader import read_pcap
from pcapforge.core.registry import ModuleRegistry, build_default_registry


class ForensicEngine:
    """Orchestrates PCAP reading and isolated module execution."""

    def __init__(self, registry: ModuleRegistry | None = None) -> None:
        self.registry = registry or build_default_registry()

    def run(
        self,
        pcap_path: Path,
        module_slugs: list[str] | None = None,
    ) -> AnalysisResult:
        """Read a PCAP and execute selected (or all) modules with fault isolation."""
        packets = read_pcap(pcap_path)
        return self.run_packets(
            pcap_path=str(pcap_path),
            packets=packets,
            module_slugs=module_slugs,
        )

    def run_packets(
        self,
        pcap_path: str,
        packets: list[PacketRecord],
        module_slugs: list[str] | None = None,
    ) -> AnalysisResult:
        """Execute selected modules over pre-loaded packets with fault isolation."""
        modules: list[DissectorModule]
        if module_slugs:
            modules = [self.registry.get(slug) for slug in module_slugs]
        else:
            modules = self.registry.list_modules()

        result = AnalysisResult(pcap_path=pcap_path)

        for module in modules:
            slug = module.metadata.slug
            result.modules_executed.append(slug)
            try:
                findings, artifacts = module.analyze(packets)
                result.findings.extend(findings)
                result.artifacts.extend(artifacts)
            except Exception as exc:  # noqa: BLE001 - intentional fault isolation boundary
                result.errors.append(
                    DiagnosticError(
                        module_slug=slug,
                        packet_index=None,
                        error_type=type(exc).__name__,
                        message=str(exc),
                    )
                )

        return result
