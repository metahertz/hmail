"""Tiny DNS stub resolver (stdlib only) for `hmail doctor`.

It asks the system's configured resolvers directly, so checking a deployment
never involves a third-party DNS-over-HTTPS service.
"""

from __future__ import annotations

import ipaddress
import os
import secrets
import socket
import struct

TYPES = {"A": 1, "CNAME": 5, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28, "SRV": 33, "TLSA": 52}
NAMES = {v: k for k, v in TYPES.items()}


class DnsError(RuntimeError):
    pass


def system_resolvers(path: str = "/etc/resolv.conf") -> list[str]:
    """The resolvers to ask: HMAIL_RESOLVERS (comma-separated addresses) if set, else the system's.

    The override is for containers, whose configured resolver is Docker's own:
    it answers for other containers' names, the mail hostname among them."""
    override = [s.strip() for s in os.environ.get("HMAIL_RESOLVERS", "").split(",") if s.strip()]
    if override and path == "/etc/resolv.conf":
        return override
    servers = []
    try:
        for line in open(path):
            parts = line.split()
            if len(parts) >= 2 and parts[0] == "nameserver":
                servers.append(parts[1])
    except OSError:
        pass
    return servers or ["127.0.0.1"]


def _encode_name(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split("."):
        raw = label.encode("idna") if not label.isascii() else label.encode()
        if not 0 < len(raw) < 64:
            raise DnsError(f"invalid DNS name {name!r}")
        out += bytes([len(raw)]) + raw
    return out + b"\0"


def _read_name(msg: bytes, pos: int) -> tuple[str, int]:
    labels, end, hops = [], None, 0
    while True:
        length = msg[pos]
        if length & 0xC0 == 0xC0:  # compression pointer
            if end is None:
                end = pos + 2
            pos = ((length & 0x3F) << 8) | msg[pos + 1]
            hops += 1
            if hops > 32:
                raise DnsError("DNS compression loop")
        elif length == 0:
            pos += 1
            break
        else:
            labels.append(msg[pos + 1:pos + 1 + length].decode("ascii", "replace"))
            pos += 1 + length
    return ".".join(labels), (end if end is not None else pos)


def _exchange(server: str, packet: bytes, timeout: float) -> bytes:
    family = socket.AF_INET6 if ":" in server else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.sendto(packet, (server, 53))
        data, _ = s.recvfrom(4096)
    if data[2] & 0x02:  # truncated: retry over TCP
        with socket.create_connection((server, 53), timeout=timeout) as s:
            s.sendall(struct.pack("!H", len(packet)) + packet)
            buf = b""
            while len(buf) < 2 or len(buf) < 2 + struct.unpack("!H", buf[:2])[0]:
                chunk = s.recv(4096)
                if not chunk:
                    break
                buf += chunk
            data = buf[2:]
    return data


def resolve(name: str, rtype: str, *, servers: list[str] | None = None, timeout: float = 4) -> list[str]:
    """Return record values as text. Empty list means NXDOMAIN or no data."""
    qtype = TYPES[rtype]
    qid = secrets.randbits(16)
    packet = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + _encode_name(name) + struct.pack("!HH", qtype, 1)
    last: Exception | None = None
    for server in servers or system_resolvers():
        try:
            msg = _exchange(server, packet, timeout)
        except OSError as e:
            last = e
            continue
        if len(msg) < 12 or struct.unpack("!H", msg[:2])[0] != qid:
            last = DnsError("malformed DNS response")
            continue
        rcode = msg[3] & 0x0F
        if rcode == 3:
            return []
        if rcode != 0:
            last = DnsError(f"resolver {server} answered rcode {rcode} for {name} {rtype}")
            continue
        return _parse_answers(msg, qtype)
    raise DnsError(f"DNS lookup failed for {name} {rtype}: {last}")


def _parse_answers(msg: bytes, qtype: int) -> list[str]:
    qd, an = struct.unpack("!HH", msg[4:8])
    pos = 12
    for _ in range(qd):
        _, pos = _read_name(msg, pos)
        pos += 4
    out = []
    for _ in range(an):
        _, pos = _read_name(msg, pos)
        rtype, _cls, _ttl, rdlen = struct.unpack("!HHIH", msg[pos:pos + 10])
        pos += 10
        rdata, start = msg[pos:pos + rdlen], pos
        pos += rdlen
        if rtype != qtype:
            continue  # e.g. the CNAME chain leading to the answer
        if rtype == 1:
            out.append(str(ipaddress.IPv4Address(rdata)))
        elif rtype == 28:
            out.append(str(ipaddress.IPv6Address(rdata)))
        elif rtype in (5, 12):
            out.append(_read_name(msg, start)[0].lower() + ".")
        elif rtype == 15:
            pref = struct.unpack("!H", rdata[:2])[0]
            out.append(f"{pref} {_read_name(msg, start + 2)[0].lower()}.")
        elif rtype == 16:
            parts, i = [], 0
            while i < len(rdata):
                n = rdata[i]
                parts.append(rdata[i + 1:i + 1 + n].decode("utf-8", "replace"))
                i += 1 + n
            out.append("".join(parts))
        elif rtype == 33:
            prio, weight, port = struct.unpack("!HHH", rdata[:6])
            out.append(f"{prio} {weight} {port} {_read_name(msg, start + 6)[0].lower()}.")
        elif rtype == 52:
            usage, selector, mtype = rdata[0], rdata[1], rdata[2]
            out.append(f"{usage} {selector} {mtype} {rdata[3:].hex()}")
    return out


def reverse_name(ip: str) -> str:
    return ipaddress.ip_address(ip).reverse_pointer
