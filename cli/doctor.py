"""`hmail dns` and `hmail doctor`: what DNS should say, and whether the world agrees."""

from __future__ import annotations

import re
import socket
import ssl
from dataclasses import dataclass

from . import dnsutil
from .config import Config
from .stalwart import Stalwart

OK, WARN, FAIL = "ok", "warn", "FAIL"


@dataclass
class Record:
    name: str   # fully qualified, no trailing dot
    type: str
    value: str  # normalised: TXT strings joined and unquoted


@dataclass
class Check:
    status: str
    title: str
    detail: str = ""


def parse_zone(text: str) -> list[Record]:
    """Parse the BIND-style lines Stalwart returns in Domain.dnsZoneFile."""
    # Long values (RSA DKIM keys) are wrapped in parentheses over several lines.
    logical, pending = [], None
    for line in text.splitlines():
        if pending is not None:
            pending += " " + line.strip()
            if line.strip().endswith(")"):
                logical.append(pending)
                pending = None
        elif line.rstrip().endswith("("):
            pending = line.strip()
        else:
            logical.append(line)
    records = []
    for line in logical:
        m = re.match(r"^(\S+)\s+IN\s+(\S+)\s+(.*)$", line.strip())
        if not m:
            continue
        name, rtype, value = m.group(1).rstrip(".").lower(), m.group(2).upper(), m.group(3).strip()
        if rtype == "TXT":
            value = "".join(re.findall(r'"((?:[^"\\]|\\.)*)"', value)).replace('\\"', '"')
        records.append(Record(name, rtype, value))
    return records


def expected_records(server: Stalwart, domain: str) -> list[Record]:
    for d in server.get("Domain"):
        if d["name"] == domain:
            # Stalwart always lists POP3, which h-mail does not serve.
            return [r for r in parse_zone(d.get("dnsZoneFile") or "") if not r.name.startswith("_pop3s.")]
    raise KeyError(f"domain {domain} is not configured on the server")


def format_records(records: list[Record]) -> str:
    width = max((len(r.name) for r in records), default=0)
    return "\n".join(f"{r.name + '.':<{width + 1}}  {r.type:<5}  {r.value}" for r in records)


def _norm(rtype: str, value: str) -> str:
    value = value.strip()
    if rtype in ("MX", "CNAME", "SRV", "PTR"):
        value = value.lower().rstrip(".")
    if rtype == "TXT":
        value = re.sub(r"\s+", " ", value)
    return value


def _is_required(r: Record, domain: str) -> bool:
    if r.type == "MX":
        return True
    if r.type == "TXT":
        return r.value.startswith("v=spf1") or "._domainkey." in r.name or r.name == f"_dmarc.{domain}"
    return False


def check_dns(records: list[Record], domain: str, resolve=dnsutil.resolve) -> list[Check]:
    checks = []
    for r in records:
        label = f"{r.type} {r.name}"
        try:
            live = resolve(r.name, r.type)
        except dnsutil.DnsError as e:
            checks.append(Check(WARN, label, str(e)))
            continue
        if _norm(r.type, r.value) in {_norm(r.type, v) for v in live}:
            checks.append(Check(OK, label))
        else:
            status = FAIL if _is_required(r, domain) else WARN
            found = "; ".join(v[:70] for v in live) if live else "no record"
            checks.append(Check(status, label, f"expected {r.value[:90]!r}, found {found}"))
    return checks


def check_addresses(mail_host: str, resolve=dnsutil.resolve) -> tuple[list[Check], list[str]]:
    """Forward and reverse DNS of the mail host. Returns checks and its IPs."""
    checks, ips = [], []
    for rtype in ("A", "AAAA"):
        try:
            ips += resolve(mail_host, rtype)
        except dnsutil.DnsError as e:
            checks.append(Check(WARN, f"{rtype} {mail_host}", str(e)))
    if not ips:
        checks.append(Check(FAIL, f"A {mail_host}", "the mail hostname does not resolve"))
        return checks, ips
    for ip in ips:
        try:
            ptr = [p.rstrip(".") for p in resolve(dnsutil.reverse_name(ip), "PTR")]
        except dnsutil.DnsError as e:
            checks.append(Check(WARN, f"PTR {ip}", str(e)))
            continue
        if mail_host.lower() in ptr:
            checks.append(Check(OK, f"PTR {ip} -> {mail_host}"))
        else:
            checks.append(Check(FAIL, f"PTR {ip}", f"reverse DNS is {ptr or 'missing'}, must be {mail_host}; "
                                                    "set it at your hosting provider"))
    return checks, ips


def check_blocklist(ips: list[str], zone: str = "zen.spamhaus.org", resolve=dnsutil.resolve) -> list[Check]:
    checks = []
    for ip in ips:
        if ":" in ip:
            continue
        name = ".".join(reversed(ip.split("."))) + "." + zone
        try:
            answers = resolve(name, "A")
        except dnsutil.DnsError as e:
            checks.append(Check(WARN, f"blocklist {zone} {ip}", str(e)))
            continue
        if not answers:
            checks.append(Check(OK, f"{ip} not listed on {zone}"))
        elif any(a.startswith("127.255.") for a in answers):
            checks.append(Check(WARN, f"blocklist {zone} {ip}",
                                "the blocklist refused this resolver; check manually from the server"))
        else:
            checks.append(Check(FAIL, f"{ip} is listed on {zone}", f"return codes {answers}"))
    return checks


def check_outbound_25(probe_domain: str = "gmail.com", resolve=dnsutil.resolve, timeout: float = 10) -> Check:
    """Many hosting providers block outbound port 25 by default."""
    title = "outbound port 25"
    try:
        mx = sorted(resolve(probe_domain, "MX"), key=lambda v: int(v.split()[0]))
    except dnsutil.DnsError as e:
        return Check(WARN, title, str(e))
    if not mx:
        return Check(WARN, title, f"{probe_domain} has no MX record to probe")
    host = mx[0].split()[1].rstrip(".")
    try:
        with socket.create_connection((host, 25), timeout=timeout) as s:
            banner = s.recv(200).decode("ascii", "replace").strip()
    except OSError as e:
        return Check(FAIL, title, f"cannot connect to {host}:25 ({e}); ask your provider to unblock port 25")
    if banner.startswith("220"):
        return Check(OK, f"{title} open (reached {host})")
    return Check(WARN, title, f"{host} answered {banner[:80]!r}")


def check_tls(host: str, port: int, timeout: float = 10) -> Check:
    title = f"TLS certificate {host}:{port}"
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with ssl.create_default_context().wrap_socket(raw, server_hostname=host):
                return Check(OK, title)
    except ssl.SSLCertVerificationError as e:
        return Check(FAIL, title, e.verify_message or str(e))
    except OSError as e:
        return Check(FAIL, title, f"cannot connect: {e}")


def run(cfg: Config, server: Stalwart, *, domains: list[str] | None = None,
        probe_domain: str = "gmail.com") -> list[Check]:
    mail_host, web_host = cfg["HMAIL_MAIL_HOST"], cfg["HMAIL_WEB_HOST"]
    checks, ips = check_addresses(mail_host)
    for domain in domains or [cfg["HMAIL_DOMAIN"]]:
        checks += check_dns(expected_records(server, domain), domain)
    checks.append(check_outbound_25(probe_domain))
    checks += check_blocklist(ips)
    if ips:
        checks += [check_tls(mail_host, 465), check_tls(mail_host, 993), check_tls(web_host, 443)]
    return checks


def render(checks: list[Check]) -> str:
    lines = []
    for c in checks:
        lines.append(f"[{c.status:^4}] {c.title}" + (f"\n         {c.detail}" if c.detail else ""))
    fails = sum(c.status == FAIL for c in checks)
    warns = sum(c.status == WARN for c in checks)
    lines.append(f"\n{len(checks) - fails - warns} ok, {warns} warnings, {fails} failures")
    return "\n".join(lines)
