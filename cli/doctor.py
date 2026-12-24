"""`hmail dns` and `hmail doctor`: what DNS should say, and whether the world agrees."""

from __future__ import annotations

import ipaddress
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
    # A name for the check that does not change with its outcome, and the
    # group it belongs to. Monitoring labels its metrics with them.
    key: str = ""
    kind: str = ""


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
            # Stalwart always lists POP3, which h-mail does not serve. Its CAA
            # records allow only Stalwart's own ACME account, which would stop
            # the HTTPS proxy (a different account) getting certificates. Its
            # TLSA records (DANE) pin the current certificate: they only work
            # on a DNSSEC-signed zone, must change with the certificate, and
            # are wrong for port 443, which the HTTPS proxy serves.
            return [r for r in parse_zone(d.get("dnsZoneFile") or "")
                    if not r.name.startswith("_pop3s.") and r.type not in ("CAA", "TLSA")]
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


def _mx_target(value: str) -> str:
    return _norm("MX", value.split()[-1]) if value.split() else ""


def _is_required(r: Record, domain: str) -> bool:
    if r.type == "MX":
        return True
    if r.type == "TXT":
        return r.value.startswith("v=spf1") or "._domainkey." in r.name or r.name == f"_dmarc.{domain}"
    return False


def check_dns(records: list[Record], domain: str, resolve=dnsutil.resolve, *, relayed: bool = False) -> list[Check]:
    """`relayed`: outgoing mail leaves through a relay, whose SPF entry the domain must carry."""
    checks = []
    for r in records:
        label = f"{r.type} {r.name}"
        try:
            live = resolve(r.name, r.type)
        except dnsutil.DnsError as e:
            checks.append(Check(WARN, label, str(e)))
            continue
        if relayed and r.type == "TXT" and r.name == domain and r.value.startswith("v=spf1"):
            spf = [v for v in live if v.strip().lower().startswith("v=spf1")]
            if any(re.search(r"\b(include|redirect)[:=]", v) for v in spf):
                checks.append(Check(OK, label + " (names another sender, as a relay needs)"))
            else:
                checks.append(Check(FAIL, label, "mail goes out through a relay, but the SPF record "
                                    f"({'; '.join(spf) or 'none'}) does not include the relay's SPF entry"))
            continue
        if _norm(r.type, r.value) in {_norm(r.type, v) for v in live}:
            checks.append(Check(OK, label))
        elif r.type == "MX" and _mx_target(r.value) in {_mx_target(v) for v in live}:
            # The number only ranks several mail servers against each other.
            checks.append(Check(OK, label + " (with a different priority, which is fine)"))
        else:
            status = FAIL if _is_required(r, domain) else WARN
            found = "; ".join(v[:70] for v in live) if live else "no record"
            checks.append(Check(status, label, f"expected {r.value[:90]!r}, found {found}"))
    for r, check in zip(records, checks):
        check.key, check.kind = f"{r.type} {r.name}", "dns"
    return checks


def check_addresses(mail_host: str, resolve=dnsutil.resolve, *, reverse: bool = True,
                    reverse_v6: bool = True) -> tuple[list[Check], list[str]]:
    """Forward and (unless `reverse` is off) reverse DNS of the mail host. Returns checks and its IPs.

    `reverse_v6` off skips the reverse lookup of IPv6 addresses, for servers
    that only receive on them: reverse DNS matters for the address mail is sent from."""
    checks, ips = [], []
    for rtype in ("A", "AAAA"):
        try:
            ips += resolve(mail_host, rtype)
        except dnsutil.DnsError as e:
            checks.append(Check(WARN, f"{rtype} {mail_host}", str(e), key=f"{rtype} {mail_host}", kind="dns"))
    # Always reported, so that monitoring has a value for it in both states.
    if not ips:
        checks.append(Check(FAIL, f"A {mail_host}", "the mail hostname does not resolve",
                            key=f"address {mail_host}", kind="dns"))
        return checks, ips
    checks.append(Check(OK, f"{mail_host} resolves to {', '.join(ips)}", key=f"address {mail_host}", kind="dns"))
    for ip in ips if reverse else []:
        if ":" in ip and not reverse_v6:
            continue
        try:
            ptr = [p.rstrip(".") for p in resolve(dnsutil.reverse_name(ip), "PTR")]
        except dnsutil.DnsError as e:
            checks.append(Check(WARN, f"PTR {ip}", str(e), key=f"PTR {ip}", kind="send"))
            continue
        if mail_host.lower() in ptr:
            checks.append(Check(OK, f"PTR {ip} -> {mail_host}", key=f"PTR {ip}", kind="send"))
        else:
            checks.append(Check(FAIL, f"PTR {ip}", f"reverse DNS is {ptr or 'missing'}, must be {mail_host}; "
                                                    "set it at your hosting provider", key=f"PTR {ip}", kind="send"))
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
    for ip, check in zip([ip for ip in ips if ":" not in ip], checks):
        check.key, check.kind = f"blocklist {ip}", "send"
    return checks


def check_outbound_25(probe_domain: str = "gmail.com", resolve=dnsutil.resolve, timeout: float = 10,
                      expect_ip: str | None = None, helo: str = "localhost") -> Check:
    """Many hosting providers block outbound port 25 by default.

    `expect_ip` is a front door's public address. Mail must then leave from it,
    which depends on a routing rule on this machine that can go missing (a
    restarted systemd-networkd removes it); mail then leaves from this
    machine's own address, the one a front door exists to avoid. Some servers,
    Google's among them, say in their greeting which address they see."""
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
            s.settimeout(timeout)
            banner = s.recv(200).decode("ascii", "replace").strip()
            seen = None
            if expect_ip and banner.startswith("220"):
                try:
                    s.sendall(f"EHLO {helo}\r\n".encode())
                    seen = re.search(r"\[(\d{1,3}(?:\.\d{1,3}){3})\]", s.recv(500).decode("ascii", "replace"))
                    s.sendall(b"QUIT\r\n")
                except OSError:
                    pass
    except OSError as e:
        return Check(FAIL, title, f"cannot connect to {host}:25 ({e}); ask your provider to unblock port 25")
    if not banner.startswith("220"):
        return Check(WARN, title, f"{host} answered {banner[:80]!r}")
    if seen and seen.group(1) != expect_ip:
        return Check(FAIL, title, f"mail leaves from {seen.group(1)}, not through the front door ({expect_ip}): "
                                  "the port-25 routing rule on this server is missing. "
                                  "`systemctl restart wg-quick@hmailfront` puts it back; "
                                  "`hmail front` shows how to stop systemd-networkd removing it")
    if seen:
        return Check(OK, f"{title} open (reached {host} from the front door's address)")
    return Check(OK, f"{title} open (reached {host})")


def check_relay(via: dict, timeout: float = 10) -> Check:
    """Can the relay be reached, and does it offer the encryption h-mail insists on?"""
    host, port = via["host"], via["port"]
    title = f"outgoing mail relay {host}:{port}"
    context = ssl._create_unverified_context() if via["allow_invalid_cert"] else ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            if via["implicit_tls"]:
                with context.wrap_socket(raw, server_hostname=host):
                    return Check(OK, f"{title} reachable (implicit TLS)")
            f = raw.makefile("rwb")

            def reply() -> str:
                lines = []
                while True:
                    line = f.readline().decode("ascii", "replace").rstrip()
                    lines.append(line)
                    if len(line) < 4 or line[3] != "-":
                        return "\n".join(lines)

            banner = reply()
            if not banner.startswith("220"):
                return Check(FAIL, title, f"answered {banner[:80]!r}")
            f.write(b"EHLO hmail-doctor\r\n")
            f.flush()
            if "STARTTLS" not in reply().upper():
                return Check(FAIL, title, "does not offer STARTTLS; h-mail will not send mail or a password unencrypted")
            f.write(b"STARTTLS\r\n")
            f.flush()
            if not reply().startswith("220"):
                return Check(FAIL, title, "refused STARTTLS")
            with context.wrap_socket(raw, server_hostname=host):
                return Check(OK, f"{title} reachable (STARTTLS)")
    except ssl.SSLCertVerificationError as e:
        return Check(FAIL, title, e.verify_message or str(e))
    except (OSError, ssl.SSLError) as e:
        return Check(FAIL, title, f"cannot connect: {e}")


def _open(host: str, port: int, timeout: float, resolve=dnsutil.resolve) -> socket.socket:
    """Connect to host:port at an address DNS gives for the name.

    The system's own name lookup is not used: it also reads the hosts file and,
    in a container, knows other containers by name. These checks are about the
    address the rest of the world is given."""
    addresses = []
    try:
        ipaddress.ip_address(host)
        addresses = [host]
    except ValueError:
        for rtype in ("A", "AAAA"):
            try:
                addresses += resolve(host, rtype)
            except dnsutil.DnsError:
                pass
    last = None
    for address in addresses or [host]:
        try:
            return socket.create_connection((address, port), timeout=timeout)
        except OSError as e:
            last = e
    raise last


def check_tls(host: str, port: int, timeout: float = 10) -> Check:
    title = f"TLS certificate {host}:{port}"
    tag = {"key": f"TLS {host}:{port}", "kind": "reach"}
    try:
        with _open(host, port, timeout) as raw:
            with ssl.create_default_context().wrap_socket(raw, server_hostname=host):
                return Check(OK, title, **tag)
    except ssl.SSLCertVerificationError as e:
        return Check(FAIL, title, e.verify_message or str(e), **tag)
    except OSError as e:
        return Check(FAIL, title, f"cannot connect: {e}", **tag)


def certificate_expiry(host: str, port: int, timeout: float = 10) -> float | None:
    """When the certificate served on host:port stops being valid (Unix time).

    None if it cannot be fetched or does not verify, which `check_tls` reports."""
    try:
        with _open(host, port, timeout) as raw:
            with ssl.create_default_context().wrap_socket(raw, server_hostname=host) as tls:
                return float(ssl.cert_time_to_seconds(tls.getpeercert()["notAfter"]))
    except (OSError, KeyError, ValueError):
        return None


def check_smtp_inbound(host: str, port: int = 25, timeout: float = 10) -> Check:
    """Does the mail hostname answer on port 25, the way other mail servers reach it?

    Connects to the public address, so it also covers a router's port forward
    or a front door. On a network that cannot reach its own public address from
    inside (no NAT loopback) this fails although mail from outside arrives."""
    title = f"incoming mail port {host}:{port}"
    tag = {"key": f"SMTP {host}:{port}", "kind": "reach"}
    try:
        with _open(host, port, timeout) as s:
            s.settimeout(timeout)
            banner = s.recv(200).decode("ascii", "replace").strip()
    except OSError as e:
        return Check(FAIL, title, f"cannot connect: {e}", **tag)
    if banner.startswith("220"):
        return Check(OK, f"{title} answers", **tag)
    return Check(FAIL, title, f"answered {banner[:80]!r} instead of a 220 greeting", **tag)


def check_front(mail_host: str, ips: list[str], door: dict) -> Check:
    def norm(ip: str) -> str:
        try:
            return str(ipaddress.ip_address(ip))
        except ValueError:
            return ip
    v4, v6 = door["public_ip"], door.get("public_ip6")
    got = {norm(ip) for ip in ips}
    allowed = {norm(v4)} | ({norm(v6)} if v6 else set())
    if norm(v4) in got and got <= allowed:
        return Check(OK, f"{mail_host} points at the front door {', '.join(sorted(got))}")
    return Check(FAIL, f"A {mail_host}", f"resolves to {', '.join(ips)}; with the front door it must be "
                 f"{v4}" + (f", optionally with an AAAA record for {v6}" if v6 else " only"))


def run(cfg: Config, server: Stalwart, *, domains: list[str] | None = None,
        probe_domain: str = "gmail.com", via: dict | None = None, door: dict | None = None) -> list[Check]:
    """`via` is the outgoing relay in use (`relay.get`), if any. With one, this
    server's reverse DNS, port 25 and blocklist status no longer matter for
    sending: the relay's do.

    `door` is the front door (`front.get`), if any. The mail hostname must then
    resolve to it; every other check works unchanged, because they follow the
    mail hostname and the port-25 probe leaves through the tunnel."""
    mail_host, web_host = cfg["HMAIL_MAIL_HOST"], cfg["HMAIL_WEB_HOST"]
    # Through a front door mail is sent over IPv4 only.
    checks, ips = check_addresses(mail_host, reverse=not via, reverse_v6=not door)
    if door and ips:
        checks.append(_tag(check_front(mail_host, ips, door), "front door address", "dns"))
    for domain in domains or [cfg["HMAIL_DOMAIN"]]:
        checks += check_dns(expected_records(server, domain), domain, relayed=bool(via))
    if via:
        checks.append(_tag(check_relay(via), "relay", "send"))
    else:
        checks.append(_tag(check_outbound_25(probe_domain, expect_ip=(door or {}).get("public_ip"), helo=mail_host),
                           "outbound port 25", "send"))
        checks += check_blocklist(ips)
    if ips:
        checks += [check_smtp_inbound(mail_host), check_tls(mail_host, 465), check_tls(mail_host, 993),
                   check_tls(web_host, 443)]
    return checks


def _tag(check: Check, key: str, kind: str) -> Check:
    check.key, check.kind = key, kind
    return check


def render(checks: list[Check]) -> str:
    lines = []
    for c in checks:
        lines.append(f"[{c.status:^4}] {c.title}" + (f"\n         {c.detail}" if c.detail else ""))
    fails = sum(c.status == FAIL for c in checks)
    warns = sum(c.status == WARN for c in checks)
    lines.append(f"\n{len(checks) - fails - warns} ok, {warns} warnings, {fails} failures")
    return "\n".join(lines)
