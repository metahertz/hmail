"""Mailboxes, their extra addresses, and the domains they live on.

A mailbox has one primary address, which is also its login. It can hold any
number of *aliases*: further addresses, on any domain the server hosts, whose
mail lands in the same mailbox and which the owner can send from. Stalwart
offers each alias as a sender identity automatically and signs outgoing mail
with the DKIM key of the domain in its From address.

Every function takes the administrator's `Stalwart` client.
"""

from __future__ import annotations

import re
import time

from .stalwart import Stalwart, StalwartError

# `+` is left out on purpose: name+tag@domain already reaches name@domain.
LOCAL_RE = re.compile(r"^[a-z0-9]([a-z0-9._-]{0,62}[a-z0-9])?$")
HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")

# Hostnames each mail domain needs served over HTTPS (client auto-configuration
# and the MTA-STS policy); `hmail dns` asks for matching CNAME records.
EDGE_PREFIXES = ("autoconfig", "autodiscover", "mta-sts", "ua-auto-config")


def split_address(text: str, default_domain: str) -> tuple[str, str]:
    """``name`` or ``name@domain`` -> (name, domain), validated and lower-cased."""
    local, _, domain = text.strip().lower().partition("@")
    domain = domain.rstrip(".") or default_domain
    if not LOCAL_RE.match(local):
        raise StalwartError(f"{text!r} is not a valid mailbox name (use letters, digits, dots, hyphens, underscores)")
    if not HOST_RE.match(domain):
        raise StalwartError(f"{domain!r} is not a valid domain")
    return local, domain


def domain_ids(server: Stalwart) -> dict[str, str]:
    return {d["name"]: d["id"] for d in server.get("Domain")}


def _domain_id(server: Stalwart, domain: str) -> str:
    ids = domain_ids(server)
    if domain not in ids:
        raise StalwartError(f"this server does not host {domain}; add it first with `hmail domain add {domain}`")
    return ids[domain]


def aliases_of(account: dict, domain_names: dict[str, str]) -> list[str]:
    """An account's alias addresses; `domain_names` maps domain id -> name."""
    return sorted(f"{a['name']}@{domain_names.get(a['domainId'], '?')}" for a in account.get("aliases", {}).values())


def list_users(server: Stalwart) -> list[dict]:
    """Every mailbox as ``{"address", "admin", "aliases", "description", "account"}``."""
    names = {i: n for n, i in domain_ids(server).items()}
    return [{"address": a["emailAddress"], "admin": a.get("roles", {}).get("@type") == "Admin",
             "aliases": aliases_of(a, names), "description": a.get("description") or "", "account": a}
            for a in server.get("Account") if a.get("@type") == "User"]


def find_user(server: Stalwart, who: str, default_domain: str) -> dict:
    """The entry from `list_users` whose primary address is `who`."""
    address = "@".join(split_address(who, default_domain))
    for user in list_users(server):
        if user["address"].lower() == address:
            return user
    raise StalwartError(f"there is no mailbox {address} (aliases cannot be used here; see `hmail user list`)")


def add_user(server: Stalwart, who: str, password: str, default_domain: str, *,
             description: str | None = None, extra: dict | None = None) -> str:
    """Create a mailbox; returns its address."""
    local, domain = split_address(who, default_domain)
    account = {"@type": "User", "name": local, "domainId": _domain_id(server, domain),
               "credentials": {"0": {"@type": "Password", "secret": password}}}
    if description:
        account["description"] = description
    account.update(extra or {})
    try:
        server.create("Account", {"new": account})
    except StalwartError as e:
        raise _in_use(e, f"{local}@{domain}") from None
    return f"{local}@{domain}"


def set_password(server: Stalwart, who: str, password: str, default_domain: str) -> str:
    user = find_user(server, who, default_domain)
    credentials = user["account"].get("credentials", {})
    key = next((k for k, c in credentials.items() if c.get("@type") == "Password"), None)
    if key is None:
        patch = {f"credentials/{len(credentials)}": {"@type": "Password", "secret": password}}
    else:
        patch = {f"credentials/{key}/secret": password}
    server.update("Account", user["account"]["id"], patch)
    return user["address"]


def remove_user(server: Stalwart, who: str, default_domain: str, *, protected: tuple[str, ...] = ()) -> str:
    """Delete a mailbox and all its mail. `protected` addresses are refused."""
    user = find_user(server, who, default_domain)
    if user["admin"]:
        raise StalwartError(f"{user['address']} is an administrator; it cannot be removed here")
    if user["address"].lower() in {p.lower() for p in protected}:
        raise StalwartError(f"{user['address']} is used by h-mail itself and cannot be removed")
    server.destroy("Account", [user["account"]["id"]])
    return user["address"]


def add_alias(server: Stalwart, who: str, alias: str, default_domain: str) -> tuple[str, str]:
    """Give a mailbox another address; returns (mailbox address, alias address)."""
    user = find_user(server, who, default_domain)
    local, domain = split_address(alias, default_domain)
    address = f"{local}@{domain}"
    existing = list(user["account"].get("aliases", {}).values())
    existing.append({"name": local, "domainId": _domain_id(server, domain)})
    try:
        _write_aliases(server, user, existing)
    except StalwartError as e:
        raise _in_use(e, address) from None
    return user["address"], address


def remove_alias(server: Stalwart, who: str, alias: str, default_domain: str) -> tuple[str, str]:
    user = find_user(server, who, default_domain)
    local, domain = split_address(alias, default_domain)
    address = f"{local}@{domain}"
    if address not in user["aliases"]:
        raise StalwartError(f"{user['address']} has no alias {address}")
    domain_id = domain_ids(server)[domain]
    kept = [a for a in user["account"]["aliases"].values() if (a["name"], a["domainId"]) != (local, domain_id)]
    _write_aliases(server, user, kept)
    return user["address"], address


def _write_aliases(server: Stalwart, user: dict, aliases: list[dict]) -> None:
    server.update("Account", user["account"]["id"], {"aliases": {str(i): a for i, a in enumerate(aliases)}})


def _in_use(error: StalwartError, address: str) -> StalwartError:
    if "primaryKeyViolation" in str(error):
        return StalwartError(f"{address} already belongs to a mailbox (as its address or an alias)")
    return error


def add_domain(server: Stalwart, domain: str, *, key_wait: float = 60) -> str:
    """Host another mail domain. Stalwart generates its DKIM keys on creation."""
    domain = domain.strip().lower().rstrip(".")
    if not HOST_RE.match(domain):
        raise StalwartError(f"{domain!r} is not a valid domain")
    if domain in domain_ids(server):
        raise StalwartError(f"this server already hosts {domain}")
    domain_id = server.create("Domain", {"new": {"name": domain}})["new"]["id"]
    # Keys are generated in the background (RSA takes a moment). Wait for them,
    # so the DNS records printed next are complete.
    wanted = len(server.get("Domain", [domain_id])[0].get("dkimManagement", {}).get("algorithms", {}))
    deadline = time.monotonic() + key_wait
    while time.monotonic() < deadline:
        if sum(k.get("domainId") == domain_id for k in server.get("DkimSignature")) >= wanted:
            break
        time.sleep(0.5)
    return domain


def remove_domain(server: Stalwart, domain: str, primary: str) -> str:
    domain = domain.strip().lower().rstrip(".")
    if domain == primary:
        raise StalwartError(f"{domain} is this deployment's primary domain and cannot be removed")
    domain_id = _domain_id(server, domain)
    in_use = [u["address"] for u in list_users(server)
              if u["account"]["domainId"] == domain_id or any(a.endswith("@" + domain) for a in u["aliases"])]
    if in_use:
        raise StalwartError(f"{domain} still has addresses on: {', '.join(sorted(in_use))}. "
                            "Remove those mailboxes or aliases first.")
    # The domain's signing keys go with it; nothing else may reference a removed domain.
    keys = [k["id"] for k in server.get("DkimSignature") if k.get("domainId") == domain_id]
    if keys:
        server.destroy("DkimSignature", keys)
    server.destroy("Domain", [domain_id])
    return domain


def edge_hosts(domains: list[str], primary: str) -> str:
    """Value for HMAIL_EDGE_HOSTS: the Caddy site addresses for these mail domains."""
    ordered = [primary] + sorted(d for d in domains if d != primary)
    return ", ".join(f"{prefix}.{d}" for d in ordered for prefix in EDGE_PREFIXES)


def directory_visible(server: Stalwart) -> bool:
    return bool(server.get_singleton("Sharing")["allowDirectoryQueries"])


def set_directory_visible(server: Stalwart, visible: bool) -> None:
    """Whether a logged-in user can look up the other mailboxes on the server."""
    server.update("Sharing", "singleton", {"allowDirectoryQueries": visible})
    server.reload_settings()
