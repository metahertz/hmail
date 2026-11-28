"""Checks shared by the native and Docker integration tests.

They run against an initialised stack that has the mailbox ``alice`` (password
``PASSWORD``) and no ``bob`` yet.
"""

from __future__ import annotations

import imaplib
import time
import urllib.error
import urllib.request

from cli import bootstrap
from cli.stalwart import CORE, MAIL, SUBMISSION, Stalwart, StalwartError

PASSWORD = "it-pass-123"
WEB_ORIGIN = "https://mail.example.org"


class Report:
    def __init__(self):
        self.failed: list[str] = []

    def check(self, name: str, ok: bool, detail: str = "") -> None:
        print(f"[{'ok' if ok else 'FAIL'}] {name}" + (f": {detail}" if detail and not ok else ""), flush=True)
        if not ok:
            self.failed.append(name)

    def finish(self) -> int:
        print(f"\n{'FAILED: ' + ', '.join(self.failed) if self.failed else 'all checks passed'}")
        return 1 if self.failed else 0


def imap_search(imap_connect, user: str, mailbox: str, *criteria: str) -> int:
    with imap_connect() as im:
        im.login(user, PASSWORD)
        im.select(mailbox, readonly=True)
        _, data = im.search(None, *criteria)
        return len(data[0].split())


def mail_checks(report: Report, cfg, runtime, imap_connect) -> None:
    """`imap_connect()` returns a fresh, unauthenticated imaplib connection."""
    check = report.check
    url = cfg["HMAIL_MGMT_URL"]
    admin = bootstrap.admin_client(cfg)
    bootstrap.create_user(admin, "bob", PASSWORD)

    check("admin credentials work in normal mode", bool(admin.get("Domain")))
    names = {l["name"] for l in admin.get("NetworkListener")}
    check("listeners created", names == set(runtime.listeners()), str(names))
    dkim = [s for s in admin.get("Domain")[0]["dnsZoneFile"].splitlines() if "_domainkey" in s]
    check("DKIM keys generated", len(dkim) >= 1)

    # The webmail calls JMAP from another origin, so the preflight must pass.
    req = urllib.request.Request(url + "/jmap", method="OPTIONS", headers={
        "Origin": WEB_ORIGIN, "Access-Control-Request-Method": "POST",
        "Access-Control-Request-Headers": "authorization,content-type"})
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            allowed = resp.headers.get("Access-Control-Allow-Origin")
        check("CORS preflight allows the webmail origin", allowed in ("*", WEB_ORIGIN), f"allow-origin={allowed!r}")
    except (urllib.error.URLError, OSError) as e:
        check("CORS preflight allows the webmail origin", False, str(e))

    # alice -> bob over JMAP, with a custom keyword on alice's copy
    alice = Stalwart(url, "alice@example.org", PASSWORD)
    acct = next(iter(alice.session()["accounts"]))
    using = [CORE, MAIL, SUBMISSION]
    r = alice.call([["Mailbox/get", {"accountId": acct, "properties": ["role"]}, "m"],
                    ["Identity/get", {"accountId": acct}, "i"]], using)
    boxes = {m["role"]: m["id"] for m in r[0][1]["list"]}
    identity = r[1][1]["list"][0]["id"]
    r = alice.call([
        ["Email/set", {"accountId": acct, "create": {"e": {
            "mailboxIds": {boxes["sent"]: True}, "keywords": {"$seen": True, "hmail-it-label": True},
            "from": [{"email": "alice@example.org"}], "to": [{"email": "bob@example.org"}],
            "subject": "integration hello",
            "bodyValues": {"b": {"value": "hello bob"}}, "textBody": [{"partId": "b", "type": "text/plain"}]}}}, "e"],
        ["EmailSubmission/set", {"accountId": acct, "create": {"s": {"emailId": "#e", "identityId": identity}}}, "s"],
    ], using)
    check("JMAP submission accepted", "created" in r[1][1] and r[1][1]["created"], str(r)[:300])

    check("message delivered to bob (seen over IMAP)", wait_delivered(imap_connect), "not found within 10s")
    labelled = imap_search(imap_connect, "alice@example.org", '"Sent Items"', "KEYWORD", "hmail-it-label")
    check("JMAP keyword is visible as an IMAP keyword", labelled == 1, f"found {labelled}")

    # Worker impersonation boundary
    worker = Stalwart(url, f"bob@example.org%{cfg['HMAIL_WORKER_USER']}", cfg["HMAIL_WORKER_PASSWORD"])
    try:
        check("worker can open bob's session", worker.session()["username"] == "bob@example.org")
    except StalwartError as e:
        check("worker can open bob's session", False, str(e))
    try:
        Stalwart(url, "bob@example.org%alice@example.org", PASSWORD).session()
        check("ordinary users cannot impersonate", False, "alice opened bob's session")
    except StalwartError:
        check("ordinary users cannot impersonate", True)
    try:
        Stalwart(url, cfg["HMAIL_WORKER_USER"], cfg["HMAIL_WORKER_PASSWORD"]).get("Account")
        check("worker has no admin rights", False, "worker listed accounts")
    except StalwartError:
        check("worker has no admin rights", True)


def wait_delivered(imap_connect, seconds: float = 10) -> bool:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            if imap_search(imap_connect, "bob@example.org", "INBOX", "SUBJECT", '"integration hello"') == 1:
                return True
        except (OSError, imaplib.IMAP4.error):
            pass  # listener still starting
        time.sleep(0.5)
    return False


class Snoozer:
    """Does to bob's test message what the webmail's snooze plugin does."""

    def __init__(self, cfg):
        self.user = Stalwart(cfg["HMAIL_MGMT_URL"], "bob@example.org", PASSWORD)
        self.account = self.user.session()["primaryAccounts"][MAIL]

    def _call(self, method: str, args: dict) -> dict:
        return self.user.call1(method, {"accountId": self.account, **args}, [CORE, MAIL])

    def boxes(self) -> dict:
        """Folder ids by role, or by name for folders without one."""
        return {b["role"] or b["name"]: b["id"]
                for b in self._call("Mailbox/get", {"properties": ["name", "role"]})["list"]}

    def message(self) -> dict:
        ids = self._call("Email/query", {"filter": {"subject": "integration hello"}})["ids"]
        return self._call("Email/get", {"ids": ids, "properties": ["mailboxIds", "keywords"]})["list"][0]

    def snooze(self, until: int) -> None:
        patch = {"mailboxIds": {self.boxes()["Snoozed"]: True},
                 "keywords/$seen": True, f"keywords/hmail-snooze-{until}": True}
        done = self._call("Email/set", {"update": {self.message()["id"]: patch}})
        assert not done.get("notUpdated"), done

    def state(self) -> str:
        """Where the message is and how it is flagged, as one comparable string."""
        m, boxes = self.message(), self.boxes()
        where = next(name for name, box in boxes.items() if box in m["mailboxIds"])
        flags = sorted(k for k in m["keywords"] if k == "$seen" or k.startswith("hmail-snooze-"))
        return " ".join([where, *flags])


def snooze_checks(report: Report, cfg) -> None:
    """Run after mail_checks: uses the message delivered to bob."""
    from worker import snooze

    def worker_pass(now: int) -> int:
        return snooze.run_once(cfg["HMAIL_MGMT_URL"], cfg["HMAIL_WORKER_USER"], cfg["HMAIL_WORKER_PASSWORD"],
                               now=now, log=lambda m: print("   ", m))

    check = report.check
    now = int(time.time())
    worker_pass(now)
    bob = Snoozer(cfg)
    check("worker creates the Snoozed folder", "Snoozed" in bob.boxes(), str(sorted(bob.boxes())))
    if "Snoozed" not in bob.boxes():
        return

    until = now + 3600
    bob.snooze(until)
    woken = worker_pass(now)
    check("a snoozed message stays put until its time", woken == 0 and bob.state() == f"Snoozed $seen hmail-snooze-{until}",
          f"woken={woken} state={bob.state()!r}")
    woken = worker_pass(until + 1)
    check("a due message returns to the Inbox, unread, without the snooze keyword",
          woken == 1 and bob.state() == "inbox", f"woken={woken} state={bob.state()!r}")
    check("a second pass finds nothing left to wake", worker_pass(until + 2) == 0)
