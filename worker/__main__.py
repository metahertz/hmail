"""h-mail worker: background jobs the mail server and webmail do not do themselves.

    python -m worker           run forever
    python -m worker --once    one pass, then exit (used by tests)

Configuration comes from the environment: HMAIL_STALWART_URL, HMAIL_WORKER_USER,
HMAIL_WORKER_PASSWORD and, optionally, HMAIL_SNOOZE_INTERVAL (seconds, default 30)
and HMAIL_METRICS_PORT (default 9102; 0 switches the metrics endpoint off).
"""

from __future__ import annotations

import os
import signal
import sys
import threading
import time

from cli.stalwart import StalwartError

from . import metrics, snooze

PASSES = metrics.Metric("hmail_snooze_passes_total", "Passes over the mailboxes looking for snoozed mail that is due.", "counter")
ERRORS = metrics.Metric("hmail_snooze_errors_total", "Passes that failed, typically because the mail server was unreachable.", "counter")
WOKEN = metrics.Metric("hmail_snooze_woken_total", "Snoozed messages returned to the Inbox.", "counter")
LAST_OK = metrics.Metric("hmail_snooze_last_success_timestamp_seconds", "When the last pass completed.")


def log(message: str) -> None:
    print(message, flush=True)


def main(argv: list[str]) -> int:
    try:
        url = os.environ["HMAIL_STALWART_URL"]
        user = os.environ["HMAIL_WORKER_USER"]
        password = os.environ["HMAIL_WORKER_PASSWORD"]
        interval = max(5, int(os.environ.get("HMAIL_SNOOZE_INTERVAL") or 30))
        port = int(os.environ.get("HMAIL_METRICS_PORT") or 9102)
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
    for counter in (PASSES, ERRORS, WOKEN):
        counter.set(0)
    if port:
        metrics.serve(port, lambda: metrics.render([PASSES, ERRORS, WOKEN, LAST_OK]))
    reachable = True
    while not stop.is_set():
        PASSES.inc()
        try:
            WOKEN.inc(snooze.run_once(url, user, password, log=log))
            LAST_OK.set(time.time())
            if not reachable:
                log("worker: mail server is reachable again")
            reachable = True
        except (StalwartError, KeyError) as e:
            ERRORS.inc()
            # Typically the mail server restarting. Say so once, then keep trying.
            if reachable:
                log(f"worker: cannot reach the mail server, will keep retrying: {e}")
            reachable = False
        stop.wait(interval)
    log("worker: stopped")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
