"""PCAP reader abstraction backed by Scapy."""

from __future__ import annotations

from pathlib import Path

from scapy.all import IP, TCP, UDP, IPv6, Raw, rdpcap  # type: ignore[attr-defined]

from pcapforge.core.contracts import PacketRecord


def read_pcap(path: Path) -> list[PacketRecord]:
    """Read a PCAP/PCAPNG file into normalized PacketRecord objects."""
    if not path.exists():
        raise FileNotFoundError(f"PCAP file not found: {path}")
    if not path.is_file():
        raise ValueError(f"PCAP path is not a file: {path}")

    scapy_packets = rdpcap(str(path))
    records: list[PacketRecord] = []

    for idx, pkt in enumerate(scapy_packets):
        src_ip = ""
        dst_ip = ""
        if IP in pkt:
            src_ip = str(pkt[IP].src)
            dst_ip = str(pkt[IP].dst)
        elif IPv6 in pkt:
            src_ip = str(pkt[IPv6].src)
            dst_ip = str(pkt[IPv6].dst)

        src_port: int | None = None
        dst_port: int | None = None
        protocol = "OTHER"
        tcp_seq: int | None = None
        tcp_ack: int | None = None
        tcp_flags = ""

        if TCP in pkt:
            protocol = "TCP"
            src_port = int(pkt[TCP].sport)
            dst_port = int(pkt[TCP].dport)
            tcp_seq = int(pkt[TCP].seq)
            tcp_ack = int(pkt[TCP].ack)
            tcp_flags = str(pkt[TCP].flags)
        elif UDP in pkt:
            protocol = "UDP"
            src_port = int(pkt[UDP].sport)
            dst_port = int(pkt[UDP].dport)

        payload = bytes(pkt[Raw].load) if Raw in pkt else b""
        timestamp = float(pkt.time) if hasattr(pkt, "time") else 0.0

        records.append(
            PacketRecord(
                index=idx,
                timestamp=timestamp,
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=src_port,
                dst_port=dst_port,
                protocol=protocol,
                payload=payload,
                tcp_seq=tcp_seq,
                tcp_ack=tcp_ack,
                tcp_flags=tcp_flags,
            )
        )

    return records
