"""TDD tests for the telnet_creds Root-me dissector module."""

from __future__ import annotations

from pathlib import Path

from scapy.all import IP, TCP, Raw, wrpcap  # type: ignore[attr-defined]
from scapy.packet import Packet

from pcapforge.core.engine import ForensicEngine
from pcapforge.exporters import export_json


def _build_telnet_fixture(path: Path) -> None:
    """Create a minimal deterministic Telnet login/password PCAP fixture."""
    path.parent.mkdir(parents=True, exist_ok=True)
    client_ip = "192.168.1.10"
    server_ip = "192.168.1.20"
    sport = 51234
    dport = 23

    # Simulate Telnet IAC negotiation + login prompt + char-by-char user/pass
    frames: list[Packet] = [
        # Server IAC WILL ECHO + login:
        IP(src=server_ip, dst=client_ip)
        / TCP(sport=dport, dport=sport, flags="PA", seq=1, ack=1)
        / Raw(load=b"\xff\xfb\x01login: "),
        # Client sends "admin\r\n" split across packets (char-by-char + chunk)
        IP(src=client_ip, dst=server_ip)
        / TCP(sport=sport, dport=dport, flags="PA", seq=1, ack=10)
        / Raw(load=b"ad"),
        IP(src=client_ip, dst=server_ip)
        / TCP(sport=sport, dport=dport, flags="PA", seq=3, ack=10)
        / Raw(load=b"min\r\n"),
        # Server Password:
        IP(src=server_ip, dst=client_ip)
        / TCP(sport=dport, dport=sport, flags="PA", seq=10, ack=8)
        / Raw(load=b"Password: "),
        # Client sends "r00tme_pass\r\n" with backspace correction ("r00tme_px\x7fass\r\n")
        IP(src=client_ip, dst=server_ip)
        / TCP(sport=sport, dport=dport, flags="PA", seq=8, ack=20)
        / Raw(load=b"r00tme_px\x7fass\r\n"),
    ]
    wrpcap(str(path), frames)


def test_telnet_creds_extracts_and_masks_by_default(tmp_path: Path) -> None:
    fixture_path = Path("tests/fixtures/telnet_creds_basic.pcap")
    if not fixture_path.exists():
        _build_telnet_fixture(fixture_path)

    engine = ForensicEngine()
    result = engine.run(fixture_path, module_slugs=["telnet_creds"])

    assert result.errors == []
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.module_slug == "telnet_creds"
    assert finding.metadata["username"] == "admin"
    assert finding.secret_value == "r00tme_pass"

    masked_json = export_json(result, reveal_secrets=False)
    assert "r00tme_pass" not in masked_json
    assert "r0*******ss" in masked_json

    revealed_json = export_json(result, reveal_secrets=True)
    assert "r00tme_pass" in revealed_json
