"""Command-line entry point for h-mail."""

from __future__ import annotations

import argparse
import getpass
import ipaddress
import os
import re
import sys

from . import accounts, bootstrap, doctor, edge, front, monitoring, relay, spam
from .config import Config, new_secret
from .runtime import RuntimeError_, get_runtime
from .stalwart import StalwartError

HOST_RE = accounts.HOST_RE


def _ask(prompt: str, default: str | None = None) -> str:
    if not sys.stdin.isatty():
        if default is not None:
            return default
        sys.exit(f"error: {prompt} is required (pass it as an option when not running interactively)")
    suffix = f" [{default}]" if default else ""
    return input(f"{prompt}{suffix}: ").strip() or (default or "")


def _host(value: str, what: str) -> str:
    value = value.strip().lower().rstrip(".")
    if not HOST_RE.match(value):
        sys.exit(f"error: {value!r} is not a valid {what}")
    return value


def cmd_init(args) -> int:
    cfg = Config.load()
    if cfg.initialised:
        sys.exit("error: already initialised. To start over, remove .env and the data volumes first.")
    if args.runtime:
        cfg["HMAIL_RUNTIME"] = args.runtime
    domain = _host(args.domain or _ask("Mail domain (the part after @)"), "domain")
    cfg["HMAIL_DOMAIN"] = domain
    cfg["HMAIL_MAIL_HOST"] = _host(args.mail_host or _ask("Mail server hostname (MX target)", f"mx.{domain}"), "hostname")
    cfg["HMAIL_WEB_HOST"] = _host(args.web_host or _ask("Webmail hostname", f"mail.{domain}"), "hostname")
    if cfg["HMAIL_MAIL_HOST"] == cfg["HMAIL_WEB_HOST"]:
        sys.exit("error: the mail server and webmail need different hostnames (both serve HTTPS paths that collide)")
    cfg["HMAIL_EDGE_HOSTS"] = accounts.edge_hosts([domain], domain)
    acme = args.acme_email if args.acme_email is not None else _ask("Email for Let's Encrypt (empty to skip TLS automation)", "")
    cfg["HMAIL_ACME_EMAIL"] = acme
    if cfg["HMAIL_RUNTIME"] == "native":
        cfg["HMAIL_MGMT_URL"] = "http://127.0.0.1:18080"
    elif args.mgmt_port:
        cfg["HMAIL_MGMT_PORT"] = str(args.mgmt_port)
        cfg["HMAIL_MGMT_URL"] = f"http://127.0.0.1:{args.mgmt_port}"
    if args.edge_network:
        if cfg["HMAIL_RUNTIME"] != "docker":
            sys.exit("error: --edge-network needs the docker runtime")
        if not args.edge_container:
            sys.exit("error: --edge-network also needs --edge-container (the proxy's container name)")
        cfg["HMAIL_EDGE_NETWORK"], cfg["HMAIL_EDGE_CONTAINER"] = args.edge_network, args.edge_container
        cfg["HMAIL_EDGE_IMPORT"] = args.edge_import or ""
        cfg["COMPOSE_FILE"] = edge.COMPOSE_NAME
        edge.write(cfg)
    user = args.user if args.user is not None else _ask("First mailbox name (before the @, empty to skip)", "")
    if user and not accounts.LOCAL_RE.match(user):
        sys.exit(f"error: {user!r} is not a valid mailbox name")
    cfg.save()

    result = bootstrap.init(cfg, get_runtime(cfg), first_user=user or None, first_password=args.password,
                            spam_reject=args.spam_reject)

    print("\nh-mail is running.\n")
    if cfg["HMAIL_RUNTIME"] == "native":
        print(f"  Development runtime: Stalwart only, at {cfg['HMAIL_MGMT_URL']} (no TLS, no webmail)")
    else:
        print(f"  Webmail:        https://{cfg['HMAIL_WEB_HOST']}/")
        print(f"  Server admin:   https://{cfg['HMAIL_MAIL_HOST']}/admin/")
    print(f"  Administrator:  {result['admin_user']}  /  {result['admin_password']}")
    if "user" in result:
        print(f"  First mailbox:  {result['user']}  /  {result['user_password']}")
    print("\nSave these now. The administrator's password is also kept in .env; a generated")
    print("mailbox password is shown only here (`hmail user passwd` sets a new one). Next steps:")
    print("  1. `hmail dns`     print the DNS records to create")
    print("  2. set reverse DNS (PTR) for the server IP to", cfg["HMAIL_MAIL_HOST"])
    print("  3. `hmail doctor`  verify DNS, port 25 and certificates")
    return 0


def cmd_up(args) -> int:
    cfg = _initialised()
    runtime = get_runtime(cfg)
    runtime.up()
    server = bootstrap.admin_client(cfg)
    server.wait_ready(120)
    # An install from before h-mail chose the resolver, or a changed HMAIL_DNS_RESOLVER.
    changed = bootstrap.ensure_resolver(cfg, runtime, server)
    if changed:
        print(f"The mail server now uses the {changed} DNS resolver (HMAIL_DNS_RESOLVER in .env chooses another).")
    print("h-mail is up.")
    return 0


def cmd_down(args) -> int:
    get_runtime(_initialised()).down()
    return 0


def cmd_dns(args) -> int:
    cfg = _initialised()
    server = bootstrap.admin_client(cfg)
    domains = [args.domain] if args.domain else _domains(cfg, server)
    for domain in domains:
        print(f"Create these records at the DNS provider for {domain}:\n")
        print(doctor.format_records(doctor.expected_records(server, domain)) + "\n")
    door = front.get(cfg)
    if door:
        print(f"Also point {cfg['HMAIL_MAIL_HOST']} and {cfg['HMAIL_WEB_HOST']} (A) at the front door, {door['public_ip']},")
        if door["public_ip6"]:
            print(f"with an AAAA record for each to {door['public_ip6']} if you want them reachable over IPv6,")
        print(f"and at its provider set the reverse DNS (PTR) of {door['public_ip']} to {cfg['HMAIL_MAIL_HOST']}.")
        return 0
    print(f"Also point {cfg['HMAIL_MAIL_HOST']} and {cfg['HMAIL_WEB_HOST']} (A/AAAA) at this server,")
    via = relay.get(server)
    if via:
        print(f"\nOutgoing mail goes through the relay {via['host']}, so no reverse DNS is needed. Instead,")
        print("extend each domain's SPF record with the entry the relay's operator documents, for example")
        print("`v=spf1 mx include:<their SPF name> -all`, or mail sent through it fails SPF.")
    else:
        print(f"and set the server IP's reverse DNS (PTR) to {cfg['HMAIL_MAIL_HOST']}.")
    return 0


def cmd_doctor(args) -> int:
    cfg = _initialised()
    server = bootstrap.admin_client(cfg)
    checks = doctor.run(cfg, server, domains=_domains(cfg, server), probe_domain=args.probe_domain,
                        via=relay.get(server), door=front.get(cfg))
    print(doctor.render(checks))
    return 1 if any(c.status == doctor.FAIL for c in checks) else 0


def _domains(cfg: Config, server) -> list[str]:
    """Every hosted mail domain, the primary one first."""
    primary = cfg["HMAIL_DOMAIN"]
    return [primary] + sorted(d for d in accounts.domain_ids(server) if d != primary)


def _new_password(given: str | None) -> tuple[str, bool]:
    """The password to set and whether it was generated (and so must be shown)."""
    if given:
        return given, False
    if sys.stdin.isatty():
        typed = getpass.getpass("Password (empty to generate): ")
        if typed:
            return typed, False
    return new_secret(12), True


def cmd_user_add(args) -> int:
    cfg = _initialised()
    password, generated = _new_password(args.password)
    address = accounts.add_user(bootstrap.admin_client(cfg), args.name, password, cfg["HMAIL_DOMAIN"],
                                description=args.description)
    print(f"Created {address}" + (f" with password {password}" if generated else ""))
    return 0


def cmd_user_list(args) -> int:
    cfg = _initialised()
    for user in accounts.list_users(bootstrap.admin_client(cfg)):
        note = "admin" if user["admin"] else ""
        print(f"{user['address']:<40} {note:<6} {user['description']}".rstrip())
        for alias in user["aliases"]:
            print(f"    also receives  {alias}")
    return 0


def cmd_user_passwd(args) -> int:
    cfg = _initialised()
    password, generated = _new_password(args.password)
    address = accounts.set_password(bootstrap.admin_client(cfg), args.user, password, cfg["HMAIL_DOMAIN"])
    print(f"Password changed for {address}" + (f": {password}" if generated else ""))
    return 0


def cmd_user_remove(args) -> int:
    cfg = _initialised()
    server = bootstrap.admin_client(cfg)
    address = accounts.find_user(server, args.user, cfg["HMAIL_DOMAIN"])["address"]
    if not args.yes:
        if not sys.stdin.isatty():
            sys.exit(f"error: removing {address} deletes all of its mail; pass --yes to confirm")
        if input(f"Delete {address} and all of its mail? Type the address to confirm: ").strip().lower() != address:
            sys.exit("Not removed.")
    accounts.remove_user(server, address, cfg["HMAIL_DOMAIN"], protected=(cfg["HMAIL_WORKER_USER"],))
    print(f"Removed {address}")
    return 0


def cmd_alias_add(args) -> int:
    cfg = _initialised()
    user, alias = accounts.add_alias(bootstrap.admin_client(cfg), args.user, args.address, cfg["HMAIL_DOMAIN"])
    print(f"{user} now also receives, and can send as, {alias}")
    return 0


def cmd_alias_remove(args) -> int:
    cfg = _initialised()
    user, alias = accounts.remove_alias(bootstrap.admin_client(cfg), args.user, args.address, cfg["HMAIL_DOMAIN"])
    print(f"{alias} removed from {user}")
    return 0


def _sync_edge(cfg: Config, server) -> None:
    """Have the HTTPS front end serve exactly the hosted domains' hostnames."""
    hosts = accounts.edge_hosts(list(accounts.domain_ids(server)), cfg["HMAIL_DOMAIN"])
    if cfg.get("HMAIL_EDGE_HOSTS") != hosts:
        cfg["HMAIL_EDGE_HOSTS"] = hosts
        cfg.save()
        if edge.enabled(cfg):
            edge.write(cfg)
        get_runtime(cfg).refresh_edge()
        door = front.get(cfg)
        if door and door["web"] == front.WEB_CADDY:
            print(f"The Caddy on the front door ({door['public_ip']}) serves these names. Make its list in\n"
                  f"/etc/caddy/hmail-front.caddy read as follows, then `systemctl reload caddy` there:\n"
                  f"  {', '.join(_web_hosts(cfg))}\n")


def _web_hosts(cfg: Config) -> list[str]:
    """Every hostname served over HTTPS."""
    extra = [h.strip() for h in (cfg.get("HMAIL_EDGE_HOSTS") or "").split(",") if h.strip()]
    return [cfg["HMAIL_MAIL_HOST"], cfg["HMAIL_WEB_HOST"]] + extra


def cmd_domain_add(args) -> int:
    cfg = _initialised()
    server = bootstrap.admin_client(cfg)
    domain = accounts.add_domain(server, args.domain)
    _sync_edge(cfg, server)
    print(f"{domain} added. Create these records at its DNS provider:\n")
    print(doctor.format_records(doctor.expected_records(server, domain)))
    print(f"\nThen give mailboxes an address on it: `hmail user add <name>@{domain}`")
    print(f"or `hmail user alias add <mailbox> <name>@{domain}`.")
    return 0


def cmd_domain_list(args) -> int:
    cfg = _initialised()
    server = bootstrap.admin_client(cfg)
    for domain in _domains(cfg, server):
        print(domain + ("  (primary)" if domain == cfg["HMAIL_DOMAIN"] else ""))
    return 0


def cmd_domain_remove(args) -> int:
    cfg = _initialised()
    server = bootstrap.admin_client(cfg)
    domain = accounts.remove_domain(server, args.domain, cfg["HMAIL_DOMAIN"])
    _sync_edge(cfg, server)
    print(f"{domain} removed. Its DNS records can be deleted.")
    return 0


def cmd_directory(args) -> int:
    server = bootstrap.admin_client(_initialised())
    if args.state:
        accounts.set_directory_visible(server, args.state == "on")
    if accounts.directory_visible(server):
        print("User directory: on. Anyone with a mailbox can look up the other mailboxes on this server.")
    else:
        print("User directory: off. Users cannot see which other mailboxes exist.")
    return 0


def cmd_spam_show(args) -> int:
    print(spam.describe(spam.get(bootstrap.admin_client(_initialised()))))
    return 0


def cmd_spam_set(args) -> int:
    if args.junk is None and args.reject is None:
        sys.exit("error: nothing to change; pass --reject <score|off> and/or --junk <score>")
    off = args.reject == "off"
    policy = spam.configure(bootstrap.admin_client(_initialised()), junk=args.junk,
                            reject=None if off else args.reject, reject_off=off)
    print(spam.describe(policy))
    return 0


def _front_steps(cfg: Config, state: dict) -> str:
    conf, script = front.DIR / front.HOME_CONF, front.DIR / front.VPS_SCRIPT
    unit = f"wg-quick@{front.INTERFACE}"
    return (f"To bring it up:\n"
            f"  1. Copy {script} to the VPS and run it there as root:\n"
            f"       scp {script} root@{state['endpoint'].rsplit(':', 1)[0]}:  &&  ssh root@... bash {front.VPS_SCRIPT}\n"
            f"     It contains the VPS's private key; delete it there afterwards.\n"
            f"  2. On this server, as root (needs the wireguard-tools package):\n"
            f"       install -m 600 {conf} /etc/wireguard/ && systemctl enable --now {unit}\n"
            f"     If this server uses systemd-networkd (`systemctl is-active systemd-networkd`), also as root,\n"
            f"     so that a restart of it does not remove the rule that sends port 25 into the tunnel:\n"
            f"       {front.networkd_command()}\n"
            f"  3. `hmail dns` for the records to change, then `hmail doctor`.")


def cmd_front_show(args) -> int:
    cfg = _initialised()
    state = front.get(cfg)
    print(front.describe(state))
    if state:
        print("\n" + _front_steps(cfg, state))
    return 0


def cmd_front_setup(args) -> int:
    cfg = _initialised()
    if cfg["HMAIL_RUNTIME"] != "docker":
        sys.exit("error: a front door needs the docker runtime")
    if front.get(cfg) and not args.force:
        sys.exit("error: a front door is already set up; --force replaces it with new keys, "
                 "after which both ends must be installed again")
    try:
        public_ip = ipaddress.ip_address(args.public_ip)
    except ValueError:
        sys.exit(f"error: {args.public_ip!r} is not an IP address")
    if public_ip.version != 4 or not public_ip.is_global:
        sys.exit(f"error: {public_ip} is not a public IPv4 address")
    front.addresses(args.tunnel_net)
    public_ip6 = None
    if args.public_ip6:
        try:
            public_ip6 = ipaddress.IPv6Address(args.public_ip6)
        except ValueError:
            sys.exit(f"error: {args.public_ip6!r} is not an IPv6 address")
        if not public_ip6.is_global:
            sys.exit(f"error: {public_ip6} is not a public IPv6 address")
    own_caddy = args.web == front.WEB_CADDY
    if own_caddy and not edge.enabled(cfg):
        sys.exit("error: --web caddy is only supported for installs behind an existing proxy "
                 "(`hmail init --edge-network`)")
    if own_caddy and args.web_proxy_protocol == "on":
        sys.exit("error: --web-proxy-protocol does not apply with --web caddy; "
                 "the front door's Caddy passes addresses in X-Forwarded-For")
    # h-mail's own Caddy is told to expect the PROXY header; someone else's proxy is not.
    web_proxy = (args.web_proxy_protocol == "on") if args.web_proxy_protocol else not edge.enabled(cfg)
    vps, _, _ = front.addresses(args.tunnel_net)
    endpoint = _host(args.endpoint, "hostname") if args.endpoint else str(public_ip)
    front.write_files(cfg, public_ip=str(public_ip), endpoint=endpoint, port=args.port,
                      tunnel_net=args.tunnel_net, web_proxy=web_proxy, web=args.web, hosts=_web_hosts(cfg),
                      public_ip6=str(public_ip6) if public_ip6 else None)
    cfg.update(HMAIL_FRONT_IP=str(public_ip), HMAIL_FRONT_ENDPOINT=f"{endpoint}:{args.port}",
               HMAIL_FRONT_NET=args.tunnel_net, HMAIL_FRONT_WEB=args.web)
    cfg.pop("HMAIL_FRONT_IP6", None)
    if public_ip6:
        cfg["HMAIL_FRONT_IP6"] = str(public_ip6)
    # Read by Caddy (compose.yaml) and by the generated files' description.
    cfg["HMAIL_FRONT_TRUST"] = f"{vps}/32" if web_proxy else "127.0.0.1/32"
    cfg.save()
    if edge.enabled(cfg):
        edge.write(cfg)
    _refresh_monitoring(cfg)
    server = bootstrap.admin_client(cfg)
    front.trust(server, f"{vps}/32")
    front.exempt(server, vps)
    print("Restarting the stack so the mail ports accept the front door ...")
    get_runtime(cfg).up()
    server.wait_ready(120)
    state = front.get(cfg)
    print("\n" + front.describe(state) + "\n\n" + _front_steps(cfg, state))
    if own_caddy:
        print(f"\nFor your proxy ({cfg['HMAIL_EDGE_CONTAINER']}) to see visitors' real addresses, have it trust "
              f"X-Forwarded-For from {vps} only (Caddy: `trusted_proxies static {vps}/32`).")
    if web_proxy and edge.enabled(cfg):
        print(f"\nYour HTTPS proxy ({cfg['HMAIL_EDGE_CONTAINER']}) must accept the PROXY protocol from {vps}; "
              "until it does, HTTPS through the front door fails.")
    return 0


def cmd_front_off(args) -> int:
    cfg = _initialised()
    if not front.get(cfg):
        print(front.describe(None))
        return 0
    for key in ("HMAIL_FRONT_IP", "HMAIL_FRONT_IP6", "HMAIL_FRONT_ENDPOINT", "HMAIL_FRONT_NET", "HMAIL_FRONT_TRUST",
                "HMAIL_FRONT_WEB"):
        cfg.pop(key, None)
    cfg.save()
    if edge.enabled(cfg):
        edge.write(cfg)
    _refresh_monitoring(cfg)
    server = bootstrap.admin_client(cfg)
    front.trust(server, None)
    front.exempt(server, None)
    get_runtime(cfg).up()
    server.wait_ready(120)
    print(front.describe(None))
    print(f"\nNow stop the tunnel on this server (as root):\n"
          f"  systemctl disable --now wg-quick@{front.INTERFACE} && rm /etc/wireguard/{front.HOME_CONF}\n"
          f"  rm -f {front.NETWORKD_DROPIN}\n"
          f"and on the VPS run `bash {front.VPS_SCRIPT} --remove`. Then point DNS back at this server.")
    return 0


def _refresh_monitoring(cfg: Config) -> None:
    """Rewrite monitoring's files after a change to what there is to watch (a front door)."""
    if monitoring.get(cfg):
        monitoring.write(cfg)


def _front_metrics_note(cfg: Config) -> str:
    door = front.get(cfg)
    if not door:
        return ""
    return (f"\n\nThe front door's HAProxy serves its metrics once its configuration has the section below.\n"
            f"A VPS set up before this version lacks it: there, append it to /etc/haproxy/hmail-front.cfg\n"
            f"and run `systemctl restart hmail-front-proxy`.\n\n{front.haproxy_metrics(door['vps'])}")


def cmd_monitoring_show(args) -> int:
    cfg = _initialised()
    print(monitoring.describe(cfg))
    return 0


def cmd_monitoring_setup(args) -> int:
    cfg = _initialised()
    if cfg["HMAIL_RUNTIME"] != "docker":
        sys.exit("error: monitoring needs the docker runtime")
    if args.network and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", args.network):
        sys.exit(f"error: {args.network!r} is not a Docker network name")
    if args.alert_webhook:
        if args.network:
            sys.exit("error: --alert-webhook configures h-mail's own Alertmanager; with --network, "
                     "alerts are sent by the Prometheus you already run")
        if not re.fullmatch(r"https?://[^\s\"'\\]+", args.alert_webhook):
            sys.exit(f"error: {args.alert_webhook!r} is not an http(s) URL")
    resolvers = args.resolver or [r for r in (cfg.get("HMAIL_RESOLVERS") or "").split(",") if r] \
        or monitoring.host_resolvers()
    for resolver in resolvers:
        try:
            ipaddress.ip_address(resolver)
        except ValueError:
            sys.exit(f"error: {resolver!r} is not an IP address")
    if not resolvers:
        sys.exit("error: this machine's DNS resolver only listens on loopback, where containers cannot reach it.\n"
                 "Name one the checks can ask with --resolver <ip> (your provider's, or a public one).")
    cfg["HMAIL_RESOLVERS"] = ",".join(resolvers)
    server = bootstrap.admin_client(cfg)
    monitoring.grant(server, cfg["HMAIL_WORKER_USER"])
    cfg.setdefault("HMAIL_METRICS_SECRET", new_secret())
    monitoring.enable(server, cfg["HMAIL_METRICS_SECRET"])
    for key, value in (("HMAIL_MONITOR_NETWORK", args.network), ("HMAIL_ALERT_WEBHOOK", args.alert_webhook),
                       ("HMAIL_GRAFANA_PORT", str(args.grafana_port) if args.grafana_port else None)):
        cfg.pop(key, None)
        if value:
            cfg[key] = value
    if not args.network:
        cfg.setdefault("HMAIL_GRAFANA_PASSWORD", new_secret(12))
    cfg["COMPOSE_FILE"] = monitoring.compose_files(cfg, on=True)
    cfg.save()
    monitoring.write(cfg)
    print("Restarting the stack with the exporter" + ("" if args.network else ", Prometheus and Grafana") + " ...")
    get_runtime(cfg).up()
    server.wait_ready(120)
    print("\n" + monitoring.describe(cfg) + _front_metrics_note(cfg))
    return 0


def cmd_monitoring_off(args) -> int:
    cfg = _initialised()
    if not monitoring.get(cfg):
        print(monitoring.describe(cfg))
        return 0
    monitoring.disable(bootstrap.admin_client(cfg))
    for key in ("HMAIL_METRICS_SECRET", "HMAIL_MONITOR_NETWORK", "HMAIL_ALERT_WEBHOOK", "HMAIL_GRAFANA_PORT",
                "HMAIL_RESOLVERS"):
        cfg.pop(key, None)
    remaining = monitoring.compose_files(cfg, on=False)
    if remaining == "compose.yaml":
        cfg.pop("COMPOSE_FILE", None)
    else:
        cfg["COMPOSE_FILE"] = remaining
    cfg.save()
    (monitoring.ROOT / monitoring.COMPOSE_NAME).unlink(missing_ok=True)
    get_runtime(cfg).up()
    bootstrap.admin_client(cfg).wait_ready(120)
    print(monitoring.describe(cfg))
    print("The files in monitoring/ and any stored metrics (Docker volumes hmail_prometheus-data and\n"
          "hmail_grafana-data) were left in place.")
    return 0


def cmd_relay_show(args) -> int:
    print(relay.describe(relay.get(bootstrap.admin_client(_initialised()))))
    return 0


def cmd_relay_set(args) -> int:
    server = bootstrap.admin_client(_initialised())
    password = args.password or os.environ.get("HMAIL_RELAY_PASSWORD")
    if args.user and not password:
        if not sys.stdin.isatty():
            sys.exit("error: pass the relay password with --password or in HMAIL_RELAY_PASSWORD")
        password = getpass.getpass(f"Password for {args.user} at {args.host}: ")
    state = relay.configure(server, _host(args.host, "relay hostname"), port=args.port, user=args.user,
                            password=password if args.user else None,
                            implicit_tls=True if args.implicit_tls else None,
                            allow_invalid_cert=args.allow_invalid_cert)
    print(relay.describe(state))
    check = doctor.check_relay(state)
    print(f"\n[{check.status:^4}] {check.title}" + (f"\n         {check.detail}" if check.detail else ""))
    return 0


def cmd_relay_off(args) -> int:
    server = bootstrap.admin_client(_initialised())
    relay.disable(server)
    print(relay.describe(None))
    return 0


def _score(value: str) -> float:
    try:
        score = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{value!r} is not a number") from None
    if not 0 < score <= 10000:
        raise argparse.ArgumentTypeError("a score must be greater than 0")
    return score


def _score_or_off(value: str):
    return "off" if value.strip().lower() == "off" else _score(value)


def _initialised() -> Config:
    cfg = Config.load()
    if not cfg.initialised:
        sys.exit("error: not initialised yet; run `hmail init` first")
    return cfg


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="hmail", description="Manage an h-mail deployment.")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("init", help="first-time setup")
    s.add_argument("--domain")
    s.add_argument("--mail-host", help="hostname of the mail server (default mx.<domain>)")
    s.add_argument("--web-host", help="hostname of the webmail (default mail.<domain>)")
    s.add_argument("--acme-email", help="contact email for Let's Encrypt; empty string disables")
    s.add_argument("--user", help="name of the first mailbox; empty string skips")
    s.add_argument("--password", help="password for the first mailbox (generated if omitted)")
    s.add_argument("--runtime", choices=["docker", "native"], help="native is for development only")
    s.add_argument("--mgmt-port", type=int, metavar="PORT",
                   help="loopback port for the management API (default 8080)")
    s.add_argument("--edge-network", metavar="NETWORK",
                   help="do not start Caddy; use the caddy-docker-proxy on this Docker network instead")
    s.add_argument("--edge-container", metavar="NAME", help="container name of that proxy")
    s.add_argument("--edge-import", metavar="SNIPPET",
                   help="Caddyfile snippet of that proxy to import into h-mail's sites")
    s.add_argument("--spam-reject", type=_score, metavar="SCORE",
                   help="refuse mail scoring this high during SMTP (default: accept it and file it in Spam)")
    s.set_defaults(fn=cmd_init)

    sub.add_parser("up", help="start the stack").set_defaults(fn=cmd_up)
    sub.add_parser("down", help="stop the stack").set_defaults(fn=cmd_down)

    s = sub.add_parser("dns", help="print the DNS records this deployment needs")
    s.add_argument("--domain", help="only this domain (default: every hosted domain)")
    s.set_defaults(fn=cmd_dns)

    s = sub.add_parser("doctor", help="check DNS, reverse DNS, port 25, blocklists and certificates")
    s.add_argument("--probe-domain", default="gmail.com", help="domain whose MX is used to test outbound port 25")
    s.set_defaults(fn=cmd_doctor)

    s = sub.add_parser("spam", help="show or change what happens to high-scoring mail")
    s.set_defaults(fn=cmd_spam_show)
    ssub = s.add_subparsers(dest="spam_cmd")
    ssub.add_parser("show", help="show the current thresholds").set_defaults(fn=cmd_spam_show)
    a = ssub.add_parser("set", help="change the thresholds")
    a.add_argument("--reject", type=_score_or_off, metavar="SCORE|off",
                   help="refuse mail scoring this high during SMTP; `off` accepts everything")
    a.add_argument("--junk", type=_score, metavar="SCORE", help="file mail scoring this high in Spam (default 5)")
    a.set_defaults(fn=cmd_spam_set)

    s = sub.add_parser("front", help="use a remote server's static address for mail, over a WireGuard tunnel")
    s.set_defaults(fn=cmd_front_show)
    fsub = s.add_subparsers(dest="front_cmd")
    fsub.add_parser("show", help="show the front door and how to bring it up").set_defaults(fn=cmd_front_show)
    a = fsub.add_parser("setup", help="write the tunnel configuration and the setup script for the VPS")
    a.add_argument("--public-ip", required=True, help="the VPS's public IPv4 address")
    a.add_argument("--public-ip6", metavar="ADDRESS",
                   help="also accept incoming connections on this IPv6 address of the VPS (outgoing mail stays IPv4)")
    a.add_argument("--endpoint", metavar="HOST", help="name or address this server reaches the VPS at (default: the public IP)")
    a.add_argument("--port", type=int, default=51820, help="WireGuard UDP port on the VPS (default 51820)")
    a.add_argument("--tunnel-net", default="10.99.25.0/30", metavar="CIDR",
                   help="private network used inside the tunnel (default 10.99.25.0/30)")
    a.add_argument("--web", choices=[front.WEB_TUNNEL, front.WEB_CADDY], default=front.WEB_TUNNEL,
                   help="ports 80/443 on the VPS: `tunnel` passes them through like the mail ports (default); "
                        "`caddy` leaves them with the Caddy already running there, which is given h-mail's "
                        "hostnames and forwards them down the tunnel")
    a.add_argument("--web-proxy-protocol", choices=["on", "off"],
                   help="announce visitors' real addresses on ports 80/443 too "
                        "(default: on with h-mail's own Caddy, off behind another proxy)")
    a.add_argument("--force", action="store_true", help="replace an existing front door with new keys")
    a.set_defaults(fn=cmd_front_setup)
    fsub.add_parser("off", help="stop using the front door").set_defaults(fn=cmd_front_off)

    s = sub.add_parser("monitoring", help="metrics, a dashboard and alerts through Prometheus and Grafana")
    s.set_defaults(fn=cmd_monitoring_show)
    msub = s.add_subparsers(dest="monitoring_cmd")
    msub.add_parser("show", help="show whether monitoring is on and how to reach it").set_defaults(fn=cmd_monitoring_show)
    a = msub.add_parser("setup", help="switch on metrics; start Prometheus and Grafana, or attach to yours")
    a.add_argument("--network", metavar="NAME",
                   help="do not start Prometheus and Grafana; let the Prometheus on this Docker network scrape h-mail")
    a.add_argument("--alert-webhook", metavar="URL",
                   help="also start Alertmanager and have it post every alert to this URL")
    a.add_argument("--grafana-port", type=int, metavar="PORT", help="loopback port for Grafana (default 3000)")
    a.add_argument("--resolver", action="append", metavar="IP",
                   help="DNS resolver for the checks (repeatable; default: this machine's, if a container can reach them)")
    a.set_defaults(fn=cmd_monitoring_setup)
    msub.add_parser("off", help="switch monitoring off").set_defaults(fn=cmd_monitoring_off)

    s = sub.add_parser("relay", help="send outgoing mail through another mail server")
    s.set_defaults(fn=cmd_relay_show)
    rsub = s.add_subparsers(dest="relay_cmd")
    rsub.add_parser("show", help="show whether a relay is in use").set_defaults(fn=cmd_relay_show)
    a = rsub.add_parser("set", help="send all outgoing mail through this server")
    a.add_argument("host", help="the relay's hostname, for example smtp.provider.example")
    a.add_argument("--port", type=int, default=587, help="default 587 (STARTTLS); 465 uses implicit TLS")
    a.add_argument("--user", help="login name at the relay")
    a.add_argument("--password", help="its password (default: HMAIL_RELAY_PASSWORD, or asked for)")
    a.add_argument("--implicit-tls", action="store_true", help="TLS from the first byte on a port other than 465")
    a.add_argument("--allow-invalid-cert", action="store_true",
                   help="do not verify the relay's certificate (private relays only)")
    a.set_defaults(fn=cmd_relay_set)
    rsub.add_parser("off", help="deliver directly again").set_defaults(fn=cmd_relay_off)

    s = sub.add_parser("user", help="manage mailboxes and their extra addresses")
    usub = s.add_subparsers(dest="user_cmd", required=True)
    a = usub.add_parser("add", help="create a mailbox")
    a.add_argument("name", help="the part before the @, or a full address on another hosted domain")
    a.add_argument("--password")
    a.add_argument("--description")
    a.set_defaults(fn=cmd_user_add)
    usub.add_parser("list", help="list mailboxes and their aliases").set_defaults(fn=cmd_user_list)
    a = usub.add_parser("passwd", help="set a mailbox's password")
    a.add_argument("user")
    a.add_argument("--password", help="generated if omitted when not at a terminal")
    a.set_defaults(fn=cmd_user_passwd)
    a = usub.add_parser("remove", help="delete a mailbox and all of its mail")
    a.add_argument("user")
    a.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    a.set_defaults(fn=cmd_user_remove)
    a = usub.add_parser("alias", help="extra addresses that deliver to a mailbox")
    asub = a.add_subparsers(dest="alias_cmd", required=True)
    for name, fn, text in (("add", cmd_alias_add, "give a mailbox another address"),
                           ("remove", cmd_alias_remove, "take an address away from a mailbox")):
        b = asub.add_parser(name, help=text)
        b.add_argument("user", help="the mailbox, by its primary address")
        b.add_argument("address", help="the alias: a name, or a full address on any hosted domain")
        b.set_defaults(fn=fn)

    s = sub.add_parser("domain", help="manage the mail domains this server hosts")
    dsub = s.add_subparsers(dest="domain_cmd", required=True)
    a = dsub.add_parser("add", help="host another domain and print its DNS records")
    a.add_argument("domain")
    a.set_defaults(fn=cmd_domain_add)
    dsub.add_parser("list", help="list hosted domains").set_defaults(fn=cmd_domain_list)
    a = dsub.add_parser("remove", help="stop hosting a domain that has no addresses left")
    a.add_argument("domain")
    a.set_defaults(fn=cmd_domain_remove)

    s = sub.add_parser("directory", help="show or change whether users can look up each other")
    s.add_argument("state", nargs="?", choices=["on", "off"])
    s.set_defaults(fn=cmd_directory)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.fn(args)
    except (StalwartError, RuntimeError_, KeyError) as e:
        msg = e.args[0] if isinstance(e, KeyError) and e.args else e
        print(f"error: {msg}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
