"""Checks shared by the native and Docker integration tests.

They run against an initialised stack that has the mailbox ``alice`` (password
``PASSWORD``) and no ``bob`` yet.
"""

from __future__ import annotations

import email.utils
import imaplib
import smtplib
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


GTUBE = "XJS*C4JDBQADN1.NSBN3*2IDNEN*GTUBE-STANDARD-ANTI-UBE-TEST-EMAIL*C.34X"
_HEADERS = ["header:X-Hmail-Test:asText", "header:Authentication-Results:asText", "header:X-Spam-Result:asText"]


def smtp_deliver(port: int, token: str, sender: str, subject: str) -> int:
    """Hand alice a message the way another mail server would; returns the SMTP reply code."""
    message = (f"From: {sender}\r\nTo: alice@example.org\r\nSubject: {subject}\r\n"
               f"Date: {email.utils.formatdate()}\r\nMessage-ID: <{token}@mail.example.net>\r\n"
               f"X-Hmail-Test: {token}\r\n\r\nintegration test\r\n")
    try:
        with smtplib.SMTP("127.0.0.1", port, timeout=60) as smtp:
            smtp.ehlo("mail.example.net")
            smtp.sendmail(sender, ["alice@example.org"], message)
        return 250
    except smtplib.SMTPResponseException as e:
        return e.smtp_code
    except smtplib.SMTPRecipientsRefused as e:
        return next(iter(e.recipients.values()))[0]


def find_delivered(cfg, token: str, seconds: float = 20) -> dict | None:
    """Alice's copy of the message carrying `token`, with its folder role and filter headers."""
    alice = Stalwart(cfg["HMAIL_MGMT_URL"], "alice@example.org", PASSWORD)
    account = alice.session()["primaryAccounts"][MAIL]
    using = [CORE, MAIL]
    roles = {b["id"]: b["role"] for b in
             alice.call1("Mailbox/get", {"accountId": account, "properties": ["role"]}, using)["list"]}
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        ids = alice.call1("Email/query", {"accountId": account}, using)["ids"]
        found = alice.call1("Email/get", {"accountId": account, "ids": ids,
                                          "properties": ["mailboxIds", "keywords", *_HEADERS]}, using)["list"]
        for message in found:
            if (message.get(_HEADERS[0]) or "").strip() == token:
                return {"folder": next(roles[i] for i in message["mailboxIds"]),
                        "auth": message.get(_HEADERS[1]) or "", "spam": message.get(_HEADERS[2]) or ""}
        time.sleep(1)
    return None


def spam_checks(report: Report, cfg, runtime) -> None:
    """Mail arriving from outside: sender checks, the spam filter, and the reject threshold.

    Needs working DNS: the forged-sender check relies on example.com's published
    SPF (`-all`) and DMARC (`p=reject`) records, which IANA maintains.
    """
    from cli import spam

    check = report.check
    port = runtime.SMTP_PORT
    admin = bootstrap.admin_client(cfg)
    run = f"{int(time.time())}"
    check("spam rejection is off by default", spam.get(admin)["reject"] is None, str(spam.get(admin)))

    code = smtp_deliver(port, f"gtube-{run}", "sender@example.net", GTUBE)
    got = find_delivered(cfg, f"gtube-{run}") if code == 250 else None
    check("a spam test message is accepted and filed in Spam",
          bool(got) and got["folder"] == "junk" and "GTUBE_TEST" in got["spam"], f"SMTP {code}, {got}")

    code = smtp_deliver(port, f"forged-{run}", "ceo@example.com", "Urgent wire transfer")
    got = find_delivered(cfg, f"forged-{run}") if code == 250 else None
    check("a forged sender fails SPF and DMARC",
          bool(got) and "spf=fail" in got["auth"] and "dmarc=fail" in got["auth"], f"SMTP {code}, {got}")

    try:
        try:
            spam.configure(admin, reject=3)
            check("a reject score below the Spam score is refused", False, "it was accepted")
        except StalwartError:
            check("a reject score below the Spam score is refused", True)
        spam.configure(admin, reject=100)
        code = smtp_deliver(port, f"gtube-rejected-{run}", "sender@example.net", GTUBE)
        check("with a reject threshold, the spam test message is refused during SMTP", code == 550, f"SMTP {code}")
        code = smtp_deliver(port, f"forged-kept-{run}", "ceo@example.com", "Urgent wire transfer")
        check("mail scoring below the threshold is still accepted", code == 250, f"SMTP {code}")
    finally:
        spam.configure(admin, reject_off=True)
    code = smtp_deliver(port, f"gtube-again-{run}", "sender@example.net", GTUBE)
    check("turning rejection off accepts the spam test message again", code == 250, f"SMTP {code}")
