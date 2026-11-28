"""h-mail worker: background jobs the mail server and webmail do not do themselves.

    python -m worker           run forever
    python -m worker --once    one pass, then exit (used by tests)

Configuration comes from the environment: HMAIL_STALWART_URL, HMAIL_WORKER_USER,
HMAIL_WORKER_PASSWORD and, optionally, HMAIL_SNOOZE_INTERVAL (seconds, default 30).
"""

from __future__ import annotations

import os
import signal
import sys
import threading

from cli.stalwart import StalwartError

from . import snooze


def log(message: str) -> None:
    print(message, flush=True)


def main(argv: list[str]) -> int:
    try:
        url = os.environ["HMAIL_STALWART_URL"]
        user = os.environ["HMAIL_WORKER_USER"]
        password = os.environ["HMAIL_WORKER_PASSWORD"]
        interval = max(5, int(os.environ.get("HMAIL_SNOOZE_INTERVAL") or 30))
    except (KeyError, ValueError) as e:
        log(f"worker: bad configuration: {e}")
        return 2

    if "--once" in argv:
        snooze.run_once(url, user, password, log=log)
        return 0

    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    log(f"worker: started; checking snoozed mail every {interval}s at {url}")
    reachable = True
    while not stop.is_set():
        try:
            snooze.run_once(url, user, password, log=log)
            if not reachable:
                log("worker: mail server is reachable again")
            reachable = True
        except (StalwartError, KeyError) as e:
            # Typically the mail server restarting. Say so once, then keep trying.
            if reachable:
                log(f"worker: cannot reach the mail server, will keep retrying: {e}")
            reachable = False
        stop.wait(interval)
    log("worker: stopped")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
