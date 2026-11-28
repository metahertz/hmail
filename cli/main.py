"""Command-line entry point for h-mail."""

from __future__ import annotations

import argparse
import getpass
import sys

from . import accounts, bootstrap, doctor, spam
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
    print("\nThese passwords are also stored in .env. Next steps:")
    print("  1. `hmail dns`     print the DNS records to create")
    print("  2. set reverse DNS (PTR) for the server IP to", cfg["HMAIL_MAIL_HOST"])
    print("  3. `hmail doctor`  verify DNS, port 25 and certificates")
    return 0


def cmd_up(args) -> int:
    cfg = _initialised()
    get_runtime(cfg).up()
    bootstrap.admin_client(cfg).wait_ready(120)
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
    print(f"Also point {cfg['HMAIL_MAIL_HOST']} and {cfg['HMAIL_WEB_HOST']} (A/AAAA) at this server,")
    print(f"and set the server IP's reverse DNS (PTR) to {cfg['HMAIL_MAIL_HOST']}.")
    return 0


def cmd_doctor(args) -> int:
    cfg = _initialised()
    server = bootstrap.admin_client(cfg)
    checks = doctor.run(cfg, server, domains=_domains(cfg, server), probe_domain=args.probe_domain)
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
        get_runtime(cfg).refresh_edge()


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
