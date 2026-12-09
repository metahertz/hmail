"""Sending outgoing mail through another mail server (a relay, or smarthost).

By default Stalwart delivers each message straight to the recipient domain's
mail servers. That needs a static address with matching reverse DNS and a clean
reputation, which a home or office connection does not have. With a relay set,
every message for a domain this server does not host is handed to one
authenticated SMTP server instead, which delivers it under its own address.

Incoming mail is unaffected, and so is mail between mailboxes on this server.
Messages are still DKIM-signed here before they leave.
"""

from __future__ import annotations

from .stalwart import Stalwart, StalwartError

NAME = "hmail-relay"
LOCAL = {"if": "is_local_domain(rcpt_domain)", "then": "'local'"}
# Stalwart's own defaults, restored by `disable`.
DIRECT_ROUTE = {"match": {"0": LOCAL}, "else": "'mx'"}
DIRECT_TLS = {"else": "'default'"}


def _named(server: Stalwart, obj: str) -> dict | None:
    return next((o for o in server.get(obj) if o.get("name") == NAME), None)


def get(server: Stalwart) -> dict | None:
    """The relay in use, or None when mail is delivered directly."""
    route = _named(server, "MtaRoute")
    strategy = server.get_singleton("MtaOutboundStrategy")
    if not route or f"'{NAME}'" not in str(strategy.get("route")):
        return None
    auth = route.get("auth") or {}
    return {"host": route["host"], "port": int(route["port"]), "user": auth.get("username") or None,
            "implicit_tls": bool(route.get("implicitTls")),
            "allow_invalid_cert": bool(route.get("allowInvalidCerts"))}


def configure(server: Stalwart, host: str, *, port: int = 587, user: str | None = None,
              password: str | None = None, implicit_tls: bool | None = None,
              allow_invalid_cert: bool = False) -> dict:
    """Route all outgoing mail through `host`. Returns the resulting state.

    The connection is always encrypted: implicit TLS (the default on port 465)
    or STARTTLS, which the relay must offer. Mail is never sent in the clear,
    and neither is the password.
    """
    if not 0 < port < 65536:
        raise StalwartError(f"{port} is not a valid port")
    if bool(user) != bool(password):
        raise StalwartError("a relay login needs both a user name and a password")
    if implicit_tls is None:
        implicit_tls = port == 465
    route = {"@type": "Relay", "name": NAME, "description": "Outgoing mail relay (managed by hmail)",
             "host": host, "port": port, "protocol": "smtp", "implicitTls": implicit_tls,
             "allowInvalidCerts": allow_invalid_cert,
             # Stalwart 1.2.2 moved the login here from authUsername/authSecret.
             "auth": ({"@type": "Basic", "username": user, "secret": {"@type": "Value", "secret": password}}
                      if user else {"@type": "None"})}
    tls = {"name": NAME, "description": "Encryption towards the outgoing mail relay (managed by hmail)",
           "startTls": "require", "dane": "disable", "mtaSts": "disable",
           "allowInvalidCerts": allow_invalid_cert}
    for obj, value in (("MtaRoute", route), ("MtaTlsStrategy", tls)):
        existing = _named(server, obj)
        if existing:
            # The name identifies the object and cannot be patched.
            server.update(obj, existing["id"], {k: v for k, v in value.items() if k != "name"})
        else:
            server.create(obj, {"relay": value})
    server.update("MtaOutboundStrategy", "singleton", {
        "route": {"match": {"0": LOCAL}, "else": f"'{NAME}'"},
        "tls": {"else": f"'{NAME}'"}})
    server.reload_settings()
    return get(server)


def disable(server: Stalwart) -> None:
    """Go back to delivering directly to each recipient's mail servers."""
    server.update("MtaOutboundStrategy", "singleton", {"route": DIRECT_ROUTE, "tls": DIRECT_TLS})
    for obj in ("MtaRoute", "MtaTlsStrategy"):
        existing = _named(server, obj)
        if existing:
            server.destroy(obj, [existing["id"]])
    server.reload_settings()


def describe(state: dict | None) -> str:
    if not state:
        return "Outgoing mail: delivered directly to each recipient's mail servers (no relay)."
    tls = "implicit TLS" if state["implicit_tls"] else "STARTTLS"
    if state["allow_invalid_cert"]:
        tls += ", certificate not verified"
    login = f"logging in as {state['user']}" if state["user"] else "without a login"
    return (f"Outgoing mail: relayed through {state['host']}:{state['port']} ({tls}), {login}.\n"
            "  The relay's own SPF entry must be in each domain's SPF record; see `hmail dns`.")
