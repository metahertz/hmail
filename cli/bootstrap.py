"""`hmail init`: take an empty deployment to a working, configured mail server.

Stalwart keeps all settings in its database and only accepts them over its
management API, so setup is a three-step dance:

1. First start with no config file puts Stalwart in *bootstrap mode*, where the
   only writable object is ``Bootstrap`` (hostname, domain, storage). Writing
   it creates the domain, DKIM keys and an administrator account.
2. Restart in *recovery mode*: management API up, no mail listeners. Listeners,
   accounts and policy are applied here so the server never accepts mail in a
   half-configured state.
3. Restart normally.
"""

from __future__ import annotations

import secrets
from pathlib import Path

from . import monitoring, spam
from .config import Config, new_secret
from .runtime import Runtime
from .stalwart import Stalwart, StalwartError

LETSENCRYPT = "https://acme-v02.api.letsencrypt.org/directory"
WORKER_NAME = "hmail-worker"
SUBMISSION_SCRIPT = "hmail-submission"


def settings_plan(runtime: Runtime) -> list[dict]:
    """Settings shared by every runtime, followed by the runtime's own."""
    return [
        {"@type": "create", "object": "NetworkListener", "value": runtime.listeners()},
        # The webmail is served from a different origin than the JMAP endpoint.
        # Requests carry an Authorization header, never cookies, so allowing any
        # origin does not expose ambient credentials.
        {"@type": "update", "object": "Http", "value": {"usePermissiveCors": True}},
        # Users cannot look up the server's other mailboxes unless the operator
        # opts in with `hmail directory on` (it feeds sharing and autocomplete).
        {"@type": "update", "object": "Sharing", "value": {"allowDirectoryQueries": False}},
        # Logged-in users may only put their own address in the From header;
        # see submission.sieve. Mail arriving from other servers is not affected.
        {"@type": "create", "object": "SieveSystemScript", "value": {"submission": {
            "name": SUBMISSION_SCRIPT, "isActive": True,
            "description": "h-mail: the From header must match the address being sent as. Do not delete.",
            "contents": (Path(__file__).parent / "submission.sieve").read_text()}}},
        {"@type": "update", "object": "MtaStageData", "value": {"script": {
            "match": {"0": {"if": "!is_empty(authenticated_as)", "then": f"'{SUBMISSION_SCRIPT}'"}},
            "else": "false"}}},
        *runtime.settings_overrides(),
    ]


def create_user(server: Stalwart, name: str, password: str, *, domain_id: str | None = None,
                description: str | None = None, extra: dict | None = None) -> str:
    """Create a mailbox account; returns its id."""
    if domain_id is None:
        domain_id = server.get("Domain")[0]["id"]
    account = {"@type": "User", "name": name, "domainId": domain_id,
               "credentials": {"0": {"@type": "Password", "secret": password}}}
    if description:
        account["description"] = description
    account.update(extra or {})
    return server.create("Account", {"new": account})["new"]["id"]


def create_worker_account(server: Stalwart, domain_id: str, password: str) -> None:
    """Service account that h-mail's worker uses to act on mailboxes.

    It holds the ``impersonate`` permission, so it can open a JMAP session as
    ``<user>%hmail-worker@<domain>`` without ever knowing a user's password,
    and may read the account list to know which mailboxes exist. For
    monitoring it may also read the domains' DNS records, the outgoing route,
    the delivery queue and the task list. It cannot change accounts or any
    other setting.
    """
    create_user(server, WORKER_NAME, password, domain_id=domain_id,
                description="h-mail worker service account (snooze, import, AI). Do not delete.",
                extra={"permissions": {"@type": "Merge", "disabledPermissions": {}, "enabledPermissions": {
                    "impersonate": True, "sysAccountGet": True, "sysAccountQuery": True,
                    **{p: True for p in monitoring.READ_PERMISSIONS}}}})


def enable_acme(server: Stalwart, domain_id: str, email: str, directory: str = LETSENCRYPT) -> None:
    """Have Stalwart obtain its own certificate for the mail ports.

    HTTP-01 is used because Caddy owns ports 80/443; the Caddyfile forwards
    ``/.well-known/acme-challenge/`` on the mail hostnames to Stalwart.
    """
    provider = server.create("AcmeProvider", {"le": {
        "description": "Let's Encrypt", "directory": directory,
        "challengeType": "Http01", "contact": {email: True}}})["le"]["id"]
    server.update("Domain", domain_id, {"certificateManagement": {
        "@type": "Automatic", "acmeProviderId": provider, "subjectAlternativeNames": {}}})


def init(cfg: Config, runtime: Runtime, *, first_user: str | None, first_password: str | None,
         spam_reject: float | None = None, log=print) -> dict:
    """Run the whole first-time setup. Returns the credentials to show the operator."""
    if cfg.initialised:
        raise StalwartError("this deployment is already initialised (HMAIL_ADMIN_PASSWORD is set in .env)")

    url = cfg["HMAIL_MGMT_URL"]
    recovery = f"hmail-setup:{new_secret()}"
    r_user, r_pass = recovery.split(":")

    log("[1/4] Starting Stalwart in bootstrap mode")
    runtime.start_stalwart(recovery_admin=recovery)
    setup = Stalwart(url, r_user, r_pass)
    setup.wait_ready(120)

    log("[2/4] Creating domain, DKIM keys and administrator")
    acme_email = cfg.get("HMAIL_ACME_EMAIL") or ""
    boot = {"defaultHostname": cfg["HMAIL_MAIL_HOST"], "defaultDomain": cfg["HMAIL_DOMAIN"],
            "generateDkimKeys": True,
            # Certificates are configured explicitly below (HTTP-01 via Caddy).
            "requestTlsCertificate": False,
            **runtime.bootstrap_overrides()}
    admin = setup.update("Bootstrap", "singleton", boot)
    if not admin.get("secret"):
        raise StalwartError(f"bootstrap did not return administrator credentials: {admin}")
    # Persist immediately: this password is shown exactly once.
    cfg["HMAIL_ADMIN_USER"], cfg["HMAIL_ADMIN_PASSWORD"] = admin["username"], admin["secret"]
    cfg["HMAIL_WORKER_USER"] = f"{WORKER_NAME}@{cfg['HMAIL_DOMAIN']}"
    cfg["HMAIL_WORKER_PASSWORD"] = new_secret()
    cfg.setdefault("HMAIL_SESSION_SECRET", secrets.token_hex(32))
    cfg.save()

    log("[3/4] Applying listeners, policy and accounts (recovery mode)")
    runtime.start_stalwart(recovery=True, recovery_admin=recovery)
    setup.wait_ready(120)
    setup.apply(settings_plan(runtime))
    runtime.adapt_defaults(setup)
    set_resolver(setup, cfg)
    if spam_reject is not None:
        spam.configure(setup, reject=spam_reject, reload=False)
    domain_id = setup.get("Domain")[0]["id"]
    create_worker_account(setup, domain_id, cfg["HMAIL_WORKER_PASSWORD"])
    # `setup_login` stops working at step 4; it is returned so tests can prove that.
    result = {"admin_user": admin["username"], "admin_password": admin["secret"], "setup_login": recovery}
    if first_user:
        first_password = first_password or new_secret(12)
        create_user(setup, first_user, first_password, domain_id=domain_id)
        result["user"] = f"{first_user}@{cfg['HMAIL_DOMAIN']}"
        result["user_password"] = first_password
    if acme_email and runtime.name == "docker":
        enable_acme(setup, domain_id, acme_email)

    log("[4/4] Starting the stack")
    runtime.up()
    live = Stalwart(url, cfg["HMAIL_ADMIN_USER"], cfg["HMAIL_ADMIN_PASSWORD"])
    live.wait_ready(120)
    # By default Stalwart downloads IP-to-ASN/country tables from github.com
    # every day. They only feed spam-score hints; off keeps the server quiet.
    # Set here because the first normal start puts this setting back to its
    # default, undoing a value written in recovery mode.
    live.update("Asn", "singleton", {"@type": "Disabled"})
    live.reload_settings()
    ensure_resolver(cfg, runtime, live)     # in case this start put it back, as it does the setting above
    return result


# HMAIL_DNS_RESOLVER -> Stalwart's DnsResolver object. The public ones validate
# DNSSEC and are asked over TLS where Stalwart offers it (Google: UDP and TCP).
RESOLVERS = {
    "cloudflare": {"@type": "Cloudflare", "useTls": True},
    "quad9": {"@type": "Quad9", "useTls": True},
    "google": {"@type": "Google"},
    "system": {"@type": "System"},
}


def resolver_choice(cfg: Config) -> str:
    """The resolver this deployment's mail server should use (a key of RESOLVERS).

    Outgoing mail uses DANE, so Stalwart validates DNSSEC on its lookups
    whenever a probe at its start (one signed answer for the root zone) says the
    resolver can. The resolver a container is given (Docker's, in front of the
    host's, often in front of a router's) may pass that probe on one start and
    not the next, and then leave signatures out of other answers: every MX
    lookup fails with "DNSSEC validation failed" and no mail leaves. A public
    validating resolver answers the same way every time, so it is the default.
    ``HMAIL_DNS_RESOLVER=system`` is for a host whose own resolver validates.

    The development runtime keeps the system's, to work without internet access.
    """
    choice = (cfg.get("HMAIL_DNS_RESOLVER") or "").strip().lower()
    if not choice:
        return "system" if cfg["HMAIL_RUNTIME"] == "native" else "cloudflare"
    if choice not in RESOLVERS:
        raise StalwartError(f"HMAIL_DNS_RESOLVER={choice!r} is not one of: {', '.join(RESOLVERS)}")
    return choice


def set_resolver(server: Stalwart, cfg: Config) -> str | None:
    """Write the chosen resolver if the server has another; returns its name if it was changed.

    Stalwart reads this setting, and tests the resolver, only when it starts.
    """
    choice = resolver_choice(cfg)
    wanted = RESOLVERS[choice]
    current = server.get_singleton("DnsResolver")
    if all(current.get(k) == v for k, v in wanted.items()):
        return None
    server.update("DnsResolver", "singleton", wanted)
    return choice


def ensure_resolver(cfg: Config, runtime: Runtime, server: Stalwart) -> str | None:
    """`set_resolver` on a running server, restarting the mail server if that changed anything."""
    changed = set_resolver(server, cfg)
    if changed:
        runtime.start_stalwart()
        server.wait_ready(120)
    return changed


def admin_client(cfg: Config) -> Stalwart:
    return Stalwart(cfg["HMAIL_MGMT_URL"], cfg["HMAIL_ADMIN_USER"], cfg["HMAIL_ADMIN_PASSWORD"])
