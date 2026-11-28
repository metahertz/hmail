"""Wakes snoozed mail.

The webmail's snooze plugin (webmail/plugins/hmail-snooze) marks a message with
the keyword ``hmail-snooze-<unix seconds>`` and moves it to the "Snoozed"
folder. That keyword is the only state: this module holds none, so the worker
can be restarted at any time and other mail clients see the same folder.

On each pass, for every mailbox on the server, messages in Snoozed whose time
has passed go back to the Inbox, unread, with the keyword removed.
"""

from __future__ import annotations

import re
import time

from cli.stalwart import CORE, MAIL, Stalwart, StalwartError

FOLDER = "Snoozed"
KEYWORD_RE = re.compile(r"^hmail-snooze-(\d{1,12})$")
PRINCIPALS = "urn:ietf:params:jmap:principals"
PAGE = 500


def list_mailbox_users(worker: Stalwart) -> list[str]:
    """Login names of every person with a mailbox, except the worker itself.

    Uses the JMAP directory, which any account may read while Stalwart's
    ``Sharing.allowDirectoryQueries`` is on (`hmail init` turns it on), so the
    worker needs no administrator rights.
    """
    session = worker.session()
    account = session["primaryAccounts"][PRINCIPALS]
    result = worker.call1("Principal/get", {"accountId": account, "ids": None}, [CORE, PRINCIPALS])
    me = session["username"].lower()
    return sorted(p["email"] for p in result["list"]
                  if p.get("type") == "individual" and p.get("email") and p["email"].lower() != me)


def wake_time(keywords: dict) -> int | None:
    """The earliest snooze time among a message's keywords, if it has one."""
    times = [int(m.group(1)) for m in map(KEYWORD_RE.match, keywords) if m]
    return min(times) if times else None


def wake_due(user: Stalwart, now: int) -> int:
    """Wake one mailbox's due messages; returns how many were moved."""
    account = user.session()["primaryAccounts"][MAIL]
    using = [CORE, MAIL]
    boxes = user.call1("Mailbox/get", {"accountId": account, "properties": ["name", "role", "parentId"]}, using)["list"]
    inbox = next((b["id"] for b in boxes if b.get("role") == "inbox"), None)
    snoozed = next((b["id"] for b in boxes if b["name"] == FOLDER and not b.get("parentId")), None)
    if inbox is None:
        return 0
    if snoozed is None:
        # Created ahead of time so the plugin always has somewhere to move mail to.
        made = user.call1("Mailbox/set", {"accountId": account, "create": {"s": {"name": FOLDER}}}, using)
        if "s" not in (made.get("created") or {}):
            raise StalwartError(f"could not create the {FOLDER} folder: {made.get('notCreated')}")
        return 0

    woken, position = 0, 0
    while True:
        responses = user.call([
            ["Email/query", {"accountId": account, "filter": {"inMailbox": snoozed},
                             "position": position, "limit": PAGE}, "q"],
            ["Email/get", {"accountId": account, "properties": ["keywords"],
                           "#ids": {"resultOf": "q", "name": "Email/query", "path": "/ids"}}, "g"],
        ], using)
        for name, body, _ in responses:
            if name == "error":
                raise StalwartError(f"JMAP error while reading {FOLDER}: {body}")
        ids, emails = responses[0][1]["ids"], responses[1][1]["list"]
        update = {}
        for email in emails:
            due = wake_time(email["keywords"])
            if due is None or due > now:
                continue  # not snoozed by us (filed here by hand), or not yet
            patch = {"mailboxIds": {inbox: True}, "keywords/$seen": None}
            patch.update({f"keywords/{k}": None for k in email["keywords"] if KEYWORD_RE.match(k)})
            update[email["id"]] = patch
        if update:
            done = user.call1("Email/set", {"accountId": account, "update": update}, using)
            woken += len(done.get("updated") or {})
            if done.get("notUpdated"):
                raise StalwartError(f"could not wake some messages: {done['notUpdated']}")
        if len(ids) < PAGE:
            return woken
        # Woken messages left the folder, so the next page starts that much earlier.
        position += len(ids) - len(update)


def run_once(url: str, worker_user: str, worker_password: str, *, now: int | None = None, log=print) -> int:
    """One pass over every mailbox. A failure in one mailbox does not stop the others."""
    now = int(time.time()) if now is None else now
    worker = Stalwart(url, worker_user, worker_password)
    total = 0
    for name in list_mailbox_users(worker):
        try:
            # `<user>%<worker>` opens the user's session with the worker's password.
            woken = wake_due(Stalwart(url, f"{name}%{worker_user}", worker_password), now)
        except (StalwartError, KeyError) as e:
            log(f"snooze: {name}: {e}")
            continue
        if woken:
            log(f"snooze: {name}: returned {woken} message(s) to the Inbox")
            total += woken
    return total
