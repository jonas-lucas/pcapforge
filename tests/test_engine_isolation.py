"""Tests for ForensicEngine fault isolation and secret masking."""

from __future__ import annotations

from pcapforge.core.contracts import Artifact, Finding, ModuleMetadata, PacketRecord
from pcapforge.core.engine import ForensicEngine
from pcapforge.core.registry import ModuleRegistry
from pcapforge.exporters import export_text


class _CrashingModule:
    metadata = ModuleMetadata(
        id="test-crash",
        slug="crashing_mod",
        name="Crashing Module",
        protocols=("TCP",),
    )

    def analyze(self, packets: list[PacketRecord]) -> tuple[list[Finding], list[Artifact]]:
        raise RuntimeError("simulated malformed frame crash")


class _HealthyModule:
    metadata = ModuleMetadata(
        id="test-ok",
        slug="healthy_mod",
        name="Healthy Module",
        protocols=("TCP",),
    )

    def analyze(self, packets: list[PacketRecord]) -> tuple[list[Finding], list[Artifact]]:
        return (
            [
                Finding(
                    module_slug="healthy_mod",
                    category="credential",
                    summary="Recovered secret",
                    secret_value="s3cr3t_val",
                )
            ],
            [
                Artifact(
                    module_slug="healthy_mod", kind="info", name="count", value=str(len(packets))
                )
            ],
        )


def test_engine_isolates_module_failures() -> None:
    registry = ModuleRegistry()
    registry.register(_CrashingModule())
    registry.register(_HealthyModule())

    engine = ForensicEngine(registry=registry)
    result = engine.run_packets(pcap_path="synthetic.pcap", packets=[])

    assert result.modules_executed == ["crashing_mod", "healthy_mod"]
    assert len(result.errors) == 1
    assert result.errors[0].module_slug == "crashing_mod"
    assert result.errors[0].error_type == "RuntimeError"
    assert len(result.findings) == 1
    assert len(result.artifacts) == 1


def test_exporter_masks_secrets_by_default() -> None:
    registry = ModuleRegistry()
    registry.register(_HealthyModule())
    engine = ForensicEngine(registry=registry)
    result = engine.run_packets(pcap_path="synthetic.pcap", packets=[])

    masked_output = export_text(result, reveal_secrets=False)
    assert "s3cr3t_val" not in masked_output
    assert "s3******al" in masked_output

    revealed_output = export_text(result, reveal_secrets=True)
    assert "s3cr3t_val" in revealed_output
