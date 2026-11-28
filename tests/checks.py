"""Checks shared by the native and Docker integration tests.

They run against an initialised stack that has the mailbox ``alice`` (password
``PASSWORD``) and no ``bob`` yet.
"""

from __future__ import annotations

import email.utils
import imaplib
import smtplib
import ssl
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
    asn = admin.get_singleton("Asn")["@type"]
    check("the daily IP-table download from GitHub is switched off", asn == "Disabled", asn)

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
    # The worker may read the account list (to find mailboxes) and nothing more.
    plain_worker = Stalwart(url, cfg["HMAIL_WORKER_USER"], cfg["HMAIL_WORKER_PASSWORD"])
    bob_id = next(a["id"] for a in admin.get("Account") if a["name"] == "bob")
    for what, attempt in (("change an account", lambda: plain_worker.update("Account", bob_id, {"description": "x"})),
                          ("read server settings", lambda: plain_worker.get("Domain"))):
        try:
            attempt()
            check(f"worker cannot {what}", False, "it was allowed")
        except StalwartError:
            check(f"worker cannot {what}", True)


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
_HEADERS = ["header:X-Hmail-Test:asText", "header:Authentication-Results:asText", "header:X-Spam-Result:asText",
            "header:DKIM-Signature:asText:all"]


def smtp_deliver(port: int, token: str, sender: str, subject: str, to: str = "alice@example.org") -> int:
    """Hand a message over the way another mail server would; returns the SMTP reply code."""
    message = (f"From: {sender}\r\nTo: {to}\r\nSubject: {subject}\r\n"
               f"Date: {email.utils.formatdate()}\r\nMessage-ID: <{token}@mail.example.net>\r\n"
               f"X-Hmail-Test: {token}\r\n\r\nintegration test\r\n")
    # Stalwart's default inbound throttle allows five connections a second from
    # one address and drops the rest; like a real sender, wait and try again.
    for attempt in range(5):
        try:
            with smtplib.SMTP("127.0.0.1", port, timeout=60) as smtp:
                smtp.ehlo("mail.example.net")
                smtp.sendmail(sender, [to], message)
            return 250
        except smtplib.SMTPServerDisconnected:
            time.sleep(1.5)
        except smtplib.SMTPResponseException as e:
            return e.smtp_code
        except smtplib.SMTPRecipientsRefused as e:
            return next(iter(e.recipients.values()))[0]
    return 0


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
            folder = next(roles[i] for i in message["mailboxIds"])
            # A message alice sent herself also sits in Sent; that copy never went through SMTP.
            if (message.get(_HEADERS[0]) or "").strip() == token and folder != "sent":
                return {"folder": folder,
                        "auth": message.get(_HEADERS[1]) or "", "spam": message.get(_HEADERS[2]) or "",
                        "dkim": " ".join(message.get(_HEADERS[3]) or [])}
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


PRINCIPALS = "urn:ietf:params:jmap:principals"


def visible_mailboxes(cfg, user: str) -> set[str]:
    """The addresses `user` can discover through the JMAP directory."""
    client = Stalwart(cfg["HMAIL_MGMT_URL"], user, PASSWORD)
    account = client.session()["primaryAccounts"][PRINCIPALS]
    found = client.call1("Principal/get", {"accountId": account, "ids": None}, [CORE, PRINCIPALS])["list"]
    return {p["email"] for p in found if p.get("email")}


def send_as(cfg, sender: str, token: str) -> bool:
    """Alice sends herself a message from `sender`, using the identity Stalwart offers for it."""
    alice = Stalwart(cfg["HMAIL_MGMT_URL"], "alice@example.org", PASSWORD)
    account = alice.session()["primaryAccounts"][MAIL]
    using = [CORE, MAIL, SUBMISSION]
    identities = {i["email"]: i["id"] for i in alice.call1("Identity/get", {"accountId": account}, using)["list"]}
    if sender not in identities:
        return False
    boxes = {m["role"]: m["id"] for m in
             alice.call1("Mailbox/get", {"accountId": account, "properties": ["role"]}, using)["list"]}
    sent = alice.call([
        ["Email/set", {"accountId": account, "create": {"e": {
            "mailboxIds": {boxes["sent"]: True}, "keywords": {"$seen": True},
            "from": [{"email": sender}], "to": [{"email": "alice@example.org"}], "subject": f"sent as {sender}",
            "header:X-Hmail-Test:asText": token,
            "bodyValues": {"b": {"value": "hello"}}, "textBody": [{"partId": "b", "type": "text/plain"}]}}}, "e"],
        ["EmailSubmission/set", {"accountId": account, "create": {"s": {"emailId": "#e", "identityId": identities[sender]}}}, "s"],
    ], using)
    return bool(sent[1][1].get("created"))


def refused(action) -> str | None:
    """The error message if `action` is refused, else None."""
    try:
        action()
    except StalwartError as e:
        return str(e)
    return None


def account_checks(report: Report, cfg, runtime) -> None:
    """The directory switch, aliases, a second domain, and the life of a mailbox.

    Run after mail_checks (needs bob). Leaves the server as it found it.
    """
    from cli import accounts, doctor
    from worker import snooze

    check = report.check
    port, primary = runtime.SMTP_PORT, cfg["HMAIL_DOMAIN"]
    admin = bootstrap.admin_client(cfg)
    run = f"{int(time.time())}"

    def arrives(to: str, token: str) -> bool:
        """Mail for `to` from outside lands in alice's mailbox, somewhere other than Sent."""
        code = smtp_deliver(port, token, "sender@example.com", f"for {to}", to)
        got = find_delivered(cfg, token) if code == 250 else None
        return bool(got) and got["folder"] != "sent"

    # Directory
    seen = visible_mailboxes(cfg, "alice@example.org")
    check("users cannot look up other mailboxes by default", seen == {"alice@example.org"}, str(seen))
    worker = Stalwart(cfg["HMAIL_MGMT_URL"], cfg["HMAIL_WORKER_USER"], cfg["HMAIL_WORKER_PASSWORD"])
    found = snooze.list_mailbox_users(worker)
    check("the worker still finds every mailbox", {"alice@example.org", "bob@example.org"} <= set(found)
          and cfg["HMAIL_WORKER_USER"] not in found, str(found))
    accounts.set_directory_visible(admin, True)
    seen = visible_mailboxes(cfg, "alice@example.org")
    check("`directory on` lets users look up other mailboxes", "bob@example.org" in seen, str(seen))
    accounts.set_directory_visible(admin, False)
    seen = visible_mailboxes(cfg, "alice@example.org")
    check("`directory off` hides them again", seen == {"alice@example.org"}, str(seen))

    # Aliases on the primary domain
    accounts.add_alias(admin, "alice", "sales", primary)
    check("mail to an alias arrives in the mailbox", arrives("sales@example.org", f"alias-{run}"))
    check("plus-addressed mail arrives in the mailbox", arrives("alice+shop@example.org", f"plus-{run}"))
    error = refused(lambda: accounts.add_alias(admin, "bob", "sales", primary))
    check("an alias that is already taken is refused", bool(error) and "already belongs" in error, str(error))
    error = refused(lambda: accounts.add_alias(admin, "bob", "alice", primary))
    check("another mailbox's address cannot be claimed as an alias", bool(error) and "already belongs" in error, str(error))
    ok = send_as(cfg, "sales@example.org", f"from-alias-{run}")
    got = find_delivered(cfg, f"from-alias-{run}") if ok else None
    check("the owner can send from the alias, DKIM-signed for its domain",
          bool(got) and "d=example.org" in got["dkim"], f"identity offered: {ok}, {got}")

    # A second domain
    error = refused(lambda: accounts.add_alias(admin, "alice", "alice@example.net", primary))
    check("an alias on a domain the server does not host is refused", bool(error) and "domain add" in error, str(error))
    accounts.add_domain(admin, "example.net")
    records = doctor.expected_records(admin, "example.net")
    kinds = {("MX" if r.type == "MX" else "SPF" if r.value.startswith("v=spf1") else "DKIM" if "._domainkey." in r.name
              else "DMARC" if r.name.startswith("_dmarc.") else "") for r in records}
    mx = next((r.value for r in records if r.type == "MX"), "")
    dkim_keys = sum("._domainkey." in r.name for r in records)
    check("a new domain gets MX, SPF, DMARC and both DKIM records, pointing at this server",
          {"MX", "SPF", "DKIM", "DMARC"} <= kinds and dkim_keys == 2 and cfg["HMAIL_MAIL_HOST"] in mx,
          f"{sorted(kinds)} dkim keys={dkim_keys} mx={mx!r}")
    check("edge hostnames cover both domains",
          "mta-sts.example.net" in accounts.edge_hosts(list(accounts.domain_ids(admin)), primary).split(", "))
    accounts.add_alias(admin, "alice", "alice@example.net", primary)
    check("mail to an alias on the second domain arrives", arrives("alice@example.net", f"net-{run}"))
    code = smtp_deliver(port, f"nobody-{run}", "sender@example.com", "nobody", "nobody@example.net")
    check("unknown addresses on the second domain are refused", code == 550, f"SMTP {code}")
    ok = send_as(cfg, "alice@example.net", f"from-net-{run}")
    got = find_delivered(cfg, f"from-net-{run}") if ok else None
    check("mail sent from the second domain is signed with that domain's key",
          bool(got) and "d=example.net" in got["dkim"] and "d=example.org" not in got["dkim"],
          f"identity offered: {ok}, {got}")
    carol = accounts.add_user(admin, "carol@example.net", PASSWORD, primary)
    check("a mailbox can live on the second domain",
          Stalwart(cfg["HMAIL_MGMT_URL"], carol, PASSWORD).session()["username"] == "carol@example.net")

    # Password change and removal
    accounts.set_password(admin, carol, "changed-pass-456", primary)
    old = refused(lambda: Stalwart(cfg["HMAIL_MGMT_URL"], carol, PASSWORD).session())
    new = refused(lambda: Stalwart(cfg["HMAIL_MGMT_URL"], carol, "changed-pass-456").session())
    check("a password change replaces the old password", bool(old) and new is None, f"old: {old}, new: {new}")
    error = refused(lambda: accounts.remove_domain(admin, "example.net", primary))
    check("a domain with addresses on it cannot be removed", bool(error) and "carol@example.net" in error
          and "alice@example.org" in error, str(error))
    for who in (cfg["HMAIL_WORKER_USER"], cfg["HMAIL_ADMIN_USER"]):
        error = refused(lambda: accounts.remove_user(admin, who, primary, protected=(cfg["HMAIL_WORKER_USER"],)))
        check(f"{who.split('@')[0]} cannot be removed", bool(error) and "cannot be removed" in error, str(error))
    smtp_deliver(port, f"carol-{run}", "sender@example.com", "for carol", carol)
    accounts.remove_user(admin, carol, primary)
    gone = refused(lambda: Stalwart(cfg["HMAIL_MGMT_URL"], carol, "changed-pass-456").session())
    code = smtp_deliver(port, f"carol-gone-{run}", "sender@example.com", "for carol", carol)
    check("a removed mailbox can no longer log in or receive mail", bool(gone) and code == 550, f"login: {gone}, SMTP {code}")

    # Clean up
    accounts.remove_alias(admin, "alice", "alice@example.net", primary)
    accounts.remove_alias(admin, "alice", "sales", primary)
    code = smtp_deliver(port, f"alias-gone-{run}", "sender@example.com", "gone", "sales@example.org")
    check("a removed alias stops receiving mail", code == 550, f"SMTP {code}")
    accounts.remove_domain(admin, "example.net", primary)
    check("an emptied domain can be removed, with its signing keys",
          "example.net" not in accounts.domain_ids(admin)
          and all(k["domainId"] in accounts.domain_ids(admin).values() for k in admin.get("DkimSignature")))
    error = refused(lambda: accounts.remove_domain(admin, primary, primary))
    check("the primary domain cannot be removed", bool(error) and "primary" in error, str(error))


def smtp_submit(runtime, login: str, header_from: str, to: str, envelope_from: str | None = None) -> int:
    """Send as a logged-in mail client would (port 587); returns the SMTP reply code."""
    message = (f"From: {header_from}\r\nTo: {to}\r\nSubject: submission test\r\n"
               f"Date: {email.utils.formatdate()}\r\nMessage-ID: <{time.time()}@client.example.org>\r\n\r\nhello\r\n")
    native = runtime.name == "native"
    try:
        with smtplib.SMTP("127.0.0.1", runtime.SUBMISSION_PORT, timeout=60) as smtp:
            smtp.ehlo("client.example.org")
            if not native:
                smtp.starttls(context=ssl._create_unverified_context())  # self-signed in tests
            smtp.login(login, PASSWORD)
            smtp.sendmail(envelope_from or login, [to], message)
        return 250
    except smtplib.SMTPResponseException as e:
        return e.smtp_code
    except smtplib.SMTPSenderRefused as e:
        return e.smtp_code
    finally:
        time.sleep(0.3)  # stay under the connection throttle


def jmap_submit_error(cfg, header_from: str) -> str | None:
    """Alice submits a message over JMAP with this From header; returns the refusal, if any."""
    alice = Stalwart(cfg["HMAIL_MGMT_URL"], "alice@example.org", PASSWORD)
    account = alice.session()["primaryAccounts"][MAIL]
    using = [CORE, MAIL, SUBMISSION]
    identities = {i["email"]: i["id"] for i in alice.call1("Identity/get", {"accountId": account}, using)["list"]}
    drafts = next(m["id"] for m in alice.call1("Mailbox/get", {"accountId": account, "properties": ["role"]}, using)["list"]
                  if m["role"] == "drafts")
    result = alice.call([
        ["Email/set", {"accountId": account, "create": {"e": {
            "mailboxIds": {drafts: True}, "from": [{"email": header_from}], "to": [{"email": "bob@example.org"}],
            "subject": "submission test",
            "bodyValues": {"b": {"value": "hello"}}, "textBody": [{"partId": "b", "type": "text/plain"}]}}}, "e"],
        ["EmailSubmission/set", {"accountId": account, "create": {
            "s": {"emailId": "#e", "identityId": identities["alice@example.org"]}}}, "s"],
    ], using)[1][1]
    if result.get("created"):
        return None
    return str(result.get("notCreated"))


def submission_checks(report: Report, cfg, runtime) -> None:
    """A logged-in user can only send mail that says it is from them. Needs alice and bob."""
    check = report.check
    alice, bob = "alice@example.org", "bob@example.org"

    code = smtp_submit(runtime, alice, f"Alice Example <{alice.upper()}>", bob)
    check("a user can send as themselves over SMTP", code == 250, f"SMTP {code}")
    code = smtp_submit(runtime, alice, bob, bob)
    check("a From header naming another user is refused over SMTP", code == 550, f"SMTP {code}")
    code = smtp_submit(runtime, alice, "ceo@example.com", bob)
    check("a From header naming an outside address is refused", code == 550, f"SMTP {code}")
    code = smtp_submit(runtime, alice, f"{alice}, {bob}", bob)
    check("a second From address cannot be smuggled in", code == 550, f"SMTP {code}")
    code = smtp_submit(runtime, alice, bob, bob, envelope_from=bob)
    check("another user's envelope sender is refused", code == 501, f"SMTP {code}")

    error = jmap_submit_error(cfg, bob)
    check("a From header naming another user is refused over JMAP (webmail)",
          bool(error) and "From address" in error, str(error))
    error = jmap_submit_error(cfg, alice)
    check("a user can send as themselves over JMAP", error is None, str(error))

    # Stalwart sends calendar reminders in the user's session, to the user, from
    # calendar-notification@<domain>; the policy must let exactly that through.
    code = smtp_submit(runtime, alice, "calendar-notification@example.org", alice)
    check("a calendar reminder to oneself is allowed", code == 250, f"SMTP {code}")
    code = smtp_submit(runtime, alice, "calendar-notification@example.org", bob)
    check("the reminder address cannot be used towards others", code == 550, f"SMTP {code}")
