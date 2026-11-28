"""What happens to incoming mail the spam filter scores highly.

Stalwart scores every message that arrives without a login. Two thresholds
decide its fate:

* at the *junk* score the message is still accepted, and filed in Spam;
* at the *reject* score the server refuses it during the SMTP conversation, so
  it is never stored and the sending server tells its user it bounced.

Rejection is off by default: everything is accepted and the worst of it sits in
Spam. Turning it on keeps blatant spam out entirely, at the price that a wrongly
rejected message never reaches the Spam folder where it could be rescued.
"""

from __future__ import annotations

from .stalwart import Stalwart, StalwartError


def get(server: Stalwart) -> dict:
    """Current policy: ``{"enabled": bool, "junk": float, "reject": float | None}``."""
    s = server.get_singleton("SpamSettings")
    # Stalwart stores "never reject" as a threshold of 0.
    return {"enabled": bool(s["enable"]), "junk": float(s["scoreSpam"]), "reject": float(s["scoreReject"]) or None}


def configure(server: Stalwart, *, junk: float | None = None, reject: float | None = None,
              reject_off: bool = False, reload: bool = True) -> dict:
    """Change either threshold; returns the resulting policy.

    ``reload=False`` is for setup, where the server is about to restart anyway.
    """
    policy = get(server)
    if junk is not None:
        policy["junk"] = float(junk)
    if reject_off:
        policy["reject"] = None
    elif reject is not None:
        policy["reject"] = float(reject)
    if policy["junk"] <= 0:
        raise StalwartError("the Spam-folder score must be greater than 0")
    if policy["reject"] is not None and policy["reject"] <= policy["junk"]:
        raise StalwartError(
            f"the reject score ({policy['reject']:g}) must be higher than the Spam-folder score "
            f"({policy['junk']:g}); otherwise nothing would ever reach the Spam folder")
    server.update("SpamSettings", "singleton", {"scoreSpam": policy["junk"], "scoreReject": policy["reject"] or 0.0})
    if reload:
        server.reload_settings()
    return policy


def describe(policy: dict) -> str:
    if not policy["enabled"]:
        return "Spam filter: off"
    reject = f"score {policy['reject']:g} or more" if policy["reject"] else "never (everything is accepted)"
    return (f"Spam filter: on\n"
            f"  Filed in the Spam folder:  score {policy['junk']:g} or more\n"
            f"  Rejected during SMTP:      {reject}")
