"""Core contracts and data models for pcapforge."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol, runtime_checkable


def mask_secret(value: str, visible_prefix: int = 2, visible_suffix: int = 2) -> str:
    """Mask sensitive values by default, preserving minimal context."""
    if not value:
        return ""
    if len(value) <= visible_prefix + visible_suffix:
        return "*" * len(value)
    hidden_len = len(value) - visible_prefix - visible_suffix
    return f"{value[:visible_prefix]}{'*' * hidden_len}{value[-visible_suffix:]}"


@dataclass(frozen=True, slots=True)
class ModuleMetadata:
    """Metadata describing a Root-me dissector module."""

    id: str
    slug: str
    name: str
    protocols: tuple[str, ...]
    supports_stream: bool = False
    description: str = ""


@dataclass(frozen=True, slots=True)
class PacketRecord:
    """Normalized packet representation decoupled from the underlying reader."""

    index: int
    timestamp: float
    src_ip: str
    dst_ip: str
    src_port: int | None
    dst_port: int | None
    protocol: str
    payload: bytes
    tcp_seq: int | None = None
    tcp_ack: int | None = None
    tcp_flags: str = ""


@dataclass(frozen=True, slots=True)
class Finding:
    """Structured security finding extracted by a dissector module."""

    module_slug: str
    category: str
    summary: str
    secret_value: str | None = None
    metadata: dict[str, str] = field(default_factory=dict[str, str])

    def render_secret(self, reveal_secrets: bool = False) -> str | None:
        """Return raw secret only when explicitly requested."""
        if self.secret_value is None:
            return None
        return self.secret_value if reveal_secrets else mask_secret(self.secret_value)


@dataclass(frozen=True, slots=True)
class Artifact:
    """Non-secret forensic artifact extracted from a capture."""

    module_slug: str
    kind: str
    name: str
    value: str


@dataclass(frozen=True, slots=True)
class DiagnosticError:
    """Isolated module execution error recorded without crashing the engine."""

    module_slug: str
    packet_index: int | None
    error_type: str
    message: str


@dataclass(slots=True)
class AnalysisResult:
    """Aggregated output of running one or more modules over a PCAP."""

    pcap_path: str
    modules_executed: list[str] = field(default_factory=list[str])
    findings: list[Finding] = field(default_factory=list[Finding])
    artifacts: list[Artifact] = field(default_factory=list[Artifact])
    errors: list[DiagnosticError] = field(default_factory=list[DiagnosticError])


@runtime_checkable
class DissectorModule(Protocol):
    """Contract implemented by every Root-me dissector module."""

    metadata: ModuleMetadata

    def analyze(self, packets: list[PacketRecord]) -> tuple[list[Finding], list[Artifact]]:
        """Analyze normalized packets and return findings and artifacts."""
        ...
