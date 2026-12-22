"""Telnet credential reconstruction dissector."""

from __future__ import annotations

import re

from pcapforge.core.contracts import Artifact, Finding, ModuleMetadata, PacketRecord

_IAC = 0xFF
_SB = 0xFA
_SE = 0xF0
_WILL = 0xFB
_DONT = 0xFE

_LOGIN_PROMPT_RE = re.compile(rb"(?:login|username|user)\s*:\s*$", re.IGNORECASE)
_PASSWORD_PROMPT_RE = re.compile(rb"password\s*:\s*$", re.IGNORECASE)


def strip_telnet_iac(data: bytes) -> bytes:
    """Remove Telnet IAC negotiation sequences from raw TCP payload."""
    out = bytearray()
    i = 0
    n = len(data)
    while i < n:
        byte = data[i]
        if byte == _IAC and i + 1 < n:
            cmd = data[i + 1]
            if cmd == _SB:
                i += 2
                while i < n - 1 and not (data[i] == _IAC and data[i + 1] == _SE):
                    i += 1
                i += 2
                continue
            if _WILL <= cmd <= _DONT and i + 2 < n:
                i += 3
                continue
            i += 2
            continue
        out.append(byte)
        i += 1
    return bytes(out)


def _apply_line_editing(raw: bytes) -> str:
    """Normalize Telnet input applying backspace/DEL (0x08 / 0x7f) and stripping CR/LF."""
    chars: list[str] = []
    text = raw.decode("utf-8", errors="replace")
    for ch in text:
        if ch in ("\x08", "\x7f"):
            if chars:
                chars.pop()
        elif ch not in ("\r", "\n", "\x00"):
            chars.append(ch)
    return "".join(chars).strip()


class TelnetCredsModule:
    """Reconstructs cleartext Telnet usernames and passwords from TCP port 23."""

    metadata = ModuleMetadata(
        id="rootme-telnet-creds",
        slug="telnet_creds",
        name="Telnet Credentials",
        protocols=("TCP", "TELNET"),
        supports_stream=True,
        description="Reconstructs Telnet login/password pairs from cleartext streams.",
    )

    def analyze(self, packets: list[PacketRecord]) -> tuple[list[Finding], list[Artifact]]:
        """Analyze Telnet packets and reconstruct login/password pairs."""
        telnet_packets = [
            p for p in packets if p.protocol == "TCP" and (p.src_port == 23 or p.dst_port == 23)
        ]
        if not telnet_packets:
            return [], []

        findings: list[Finding] = []
        artifacts: list[Artifact] = []

        # Track per-session state keyed by (client_ip, client_port, server_ip, server_port)
        state: dict[tuple[str, int, str, int], dict[str, object]] = {}

        for pkt in telnet_packets:
            if pkt.src_port is None or pkt.dst_port is None or not pkt.payload:
                continue

            cleaned = strip_telnet_iac(pkt.payload)
            if not cleaned:
                continue

            is_server_to_client = pkt.src_port == 23
            if is_server_to_client:
                key = (pkt.dst_ip, pkt.dst_port, pkt.src_ip, pkt.src_port)
                sess = state.setdefault(
                    key,
                    {"expect": None, "buf": bytearray(), "username": None},
                )
                if _LOGIN_PROMPT_RE.search(cleaned):
                    sess["expect"] = "username"
                    sess["buf"] = bytearray()
                elif _PASSWORD_PROMPT_RE.search(cleaned):
                    sess["expect"] = "password"
                    sess["buf"] = bytearray()
            else:
                key = (pkt.src_ip, pkt.src_port, pkt.dst_ip, pkt.dst_port)
                sess = state.setdefault(
                    key,
                    {"expect": None, "buf": bytearray(), "username": None},
                )
                expect = sess.get("expect")
                if expect not in ("username", "password"):
                    continue

                buf = sess["buf"]
                assert isinstance(buf, bytearray)
                buf.extend(cleaned)

                if b"\n" in buf or b"\r" in buf:
                    value = _apply_line_editing(bytes(buf))
                    buf.clear()
                    if expect == "username":
                        sess["username"] = value
                        sess["expect"] = None
                        artifacts.append(
                            Artifact(
                                module_slug=self.metadata.slug,
                                kind="username",
                                name="telnet.username",
                                value=value,
                            )
                        )
                    elif expect == "password":
                        username = str(sess.get("username") or "<unknown>")
                        findings.append(
                            Finding(
                                module_slug=self.metadata.slug,
                                category="credential",
                                summary=f"Telnet credentials for user '{username}'",
                                secret_value=value,
                                metadata={
                                    "username": username,
                                    "client": f"{key[0]}:{key[1]}",
                                    "server": f"{key[2]}:{key[3]}",
                                },
                            )
                        )
                        sess["expect"] = None

        return findings, artifacts
