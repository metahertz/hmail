"""h-mail's single metrics endpoint for Prometheus.

    python -m worker.exporter

One scrape of ``/metrics`` returns everything worth watching about an h-mail
deployment, so that a Prometheus needs one target and no credentials:

* the mail server's own metrics (``stalwart_*``), fetched from its
  password-protected endpoint;
* the metrics of the other parts, when they are there: the worker, h-mail's
  Caddy, the front door's HAProxy (``HMAIL_EXPORTER_SOURCES``);
* ``hmail_up{component=...}``: whether each of those answered;
* the delivery queue's size and the age of its oldest message, and tasks the
  mail server has given up retrying (a certificate renewal, for one);
* every `hmail doctor` check as ``hmail_check_status`` (0 ok, 1 warning,
  2 failure), re-run every few minutes: DNS records, reverse DNS, the
  blocklist, outbound port 25, the public mail ports and certificates;
* when each public certificate expires.

Configuration comes from the environment: HMAIL_STALWART_URL, HMAIL_WORKER_USER
and HMAIL_WORKER_PASSWORD (the service account, which `hmail monitoring setup`
allows to read what is needed), HMAIL_METRICS_USER and HMAIL_METRICS_SECRET
(the mail server's metrics endpoint), HMAIL_DOMAIN, HMAIL_MAIL_HOST,
HMAIL_WEB_HOST and the HMAIL_FRONT_* settings. Optional: HMAIL_EXPORTER_PORT
(9105), HMAIL_CHECK_INTERVAL (seconds, 300), HMAIL_EXPORTER_SOURCES
(``name=url`` pairs separated by commas) and HMAIL_RESOLVERS (the DNS servers
the checks ask; in a container, Docker's own would answer for the mail
hostname with the mail server's container).

The endpoint itself has no password. It is meant for a private Docker network.
"""

from __future__ import annotations

import base64
import calendar
import os
import signal
import sys
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from cli import accounts, doctor, front, relay
from cli.config import Config
from cli.stalwart import Stalwart, StalwartError, forwarded_for

from .metrics import Metric, render, serve

STATUS = {doctor.OK: 0, doctor.WARN: 1, doctor.FAIL: 2}
FETCH_TIMEOUT = 8
QUEUE_PAGE = 500


def log(message: str) -> None:
    print(message, flush=True)


def fetch(url: str, auth: tuple[str, str] | None = None, timeout: float = FETCH_TIMEOUT) -> str:
    # The mail server expects the header; the other sources ignore it.
    req = urllib.request.Request(url, headers=forwarded_for(url))
    if auth:
        req.add_header("Authorization", "Basic " + base64.b64encode(":".join(auth).encode()).decode())
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", "replace")


def merge(texts: list[str]) -> str:
    """Join several sources' metrics, keeping each metric family from the first source that has it.

    Two programs can export a family of the same name (Go's runtime metrics,
    say); Prometheus rejects a scrape in which one appears twice."""
    seen: set[str] = set()
    out = []
    for text in texts:
        mine: set[str] = set()
        skipping = False
        for line in text.splitlines():
            if line.startswith("# HELP ") or line.startswith("# TYPE "):
                name = line.split(" ", 3)[2]
                skipping = name in seen
                mine.add(name)
            elif not line.strip() or line.startswith("#"):
                continue
            if not skipping:
                out.append(line)
        seen |= mine
    return "\n".join(out) + "\n" if out else ""


def parse_time(value: str) -> float | None:
    """Seconds since the epoch for an RFC 3339 UTC timestamp, as the mail server writes them."""
    try:
        return float(calendar.timegm(time.strptime(value[:19], "%Y-%m-%dT%H:%M:%S")))
    except (TypeError, ValueError):
        return None


def queue_metrics(server: Stalwart, now: float) -> list[Metric]:
    found = server.call1("x:QueuedMessage/query", {"calculateTotal": True, "limit": QUEUE_PAGE})
    ids = found.get("ids") or []
    size = Metric("hmail_queue_messages", "Messages waiting in the delivery queue.")
    size.set(found.get("total", len(ids)))
    oldest = Metric("hmail_queue_oldest_message_age_seconds",
                    "How long the oldest message has been waiting in the delivery queue (0 when it is empty).")
    created = []
    if ids:
        listed = server.call1("x:QueuedMessage/get", {"ids": ids, "properties": ["createdAt"]})["list"]
        created = [t for t in (parse_time(m.get("createdAt")) for m in listed) if t]
    oldest.set(max(0.0, now - min(created)) if created else 0)
    return [size, oldest]


def task_metrics(server: Stalwart) -> list[Metric]:
    stalled = Metric("hmail_tasks_stalled", "Background tasks the mail server has stopped retrying for now, by type.")
    counts: dict[str, int] = {}
    for task in server.get("Task"):
        kind = task.get("@type") or "unknown"
        counts.setdefault(kind, 0)
        if (task.get("status") or {}).get("@type") == "Stalled":
            counts[kind] += 1
    for kind, count in sorted(counts.items()):
        stalled.set(count, type=kind)
    return [stalled]


class Exporter:
    def __init__(self, env: dict):
        self.cfg = Config({k: v for k, v in env.items() if k.startswith("HMAIL_")})
        self.url = env["HMAIL_STALWART_URL"].rstrip("/")
        self.server_login = (env["HMAIL_WORKER_USER"], env["HMAIL_WORKER_PASSWORD"])
        user, secret = env.get("HMAIL_METRICS_USER"), env.get("HMAIL_METRICS_SECRET")
        self.sources: dict[str, tuple[str, tuple[str, str] | None]] = {
            "stalwart": (f"{self.url}/metrics/prometheus", (user, secret) if user and secret else None)}
        for pair in (env.get("HMAIL_EXPORTER_SOURCES") or "").split(","):
            name, _, url = pair.strip().partition("=")
            if name and url:
                self.sources[name] = (url, None)
        self.interval = max(30, int(env.get("HMAIL_CHECK_INTERVAL") or 300))
        self._lock = threading.Lock()
        self._checks: list[Metric] = []

    def server(self) -> Stalwart:
        return Stalwart(self.url, *self.server_login, timeout=FETCH_TIMEOUT)

    # -- on every scrape -----------------------------------------------------

    def _source(self, name: str) -> tuple[str, str | None]:
        url, auth = self.sources[name]
        try:
            return name, fetch(url, auth)
        except (urllib.error.URLError, OSError, ValueError):
            return name, None

    def _server_metrics(self) -> list[Metric]:
        out = []
        server = self.server()
        for collect in (lambda: queue_metrics(server, time.time()), lambda: task_metrics(server)):
            try:
                out += collect()
            except (StalwartError, KeyError, IndexError):
                pass   # hmail_up{component="stalwart"} already says the server is in trouble
        return out

    def collect(self) -> str:
        with ThreadPoolExecutor(max_workers=len(self.sources) + 1) as pool:
            api = pool.submit(self._server_metrics)
            fetched = list(pool.map(self._source, self.sources))
            own = api.result()
        up = Metric("hmail_up", "Whether this part of the deployment answered when its metrics were fetched.")
        for name, text in fetched:
            up.set(0 if text is None else 1, component=name)
        with self._lock:
            checks = list(self._checks)
        return merge([render([up, *own, *checks])] + [text for _, text in fetched if text])

    # -- every few minutes ---------------------------------------------------

    def run_checks(self) -> None:
        started = time.time()
        cfg, server = self.cfg, self.server()
        primary = cfg["HMAIL_DOMAIN"]
        domains = [primary] + sorted(d for d in accounts.domain_ids(server) if d != primary)
        results = doctor.run(cfg, server, domains=domains, via=relay.get(server), door=front.get(cfg))

        status = Metric("hmail_check_status", "Outcome of one `hmail doctor` check: 0 ok, 1 warning, 2 failure.")
        worst: dict[tuple[str, str], int] = {}
        for check in results:
            key = (check.key or check.title, check.kind or "other")
            worst[key] = max(worst.get(key, 0), STATUS[check.status])
        for (key, kind), value in worst.items():
            status.set(value, check=key, kind=kind)

        expiry = Metric("hmail_certificate_expiry_timestamp_seconds",
                        "When the certificate served on this public port stops being valid.")
        for host, port in ((cfg["HMAIL_MAIL_HOST"], 465), (cfg["HMAIL_MAIL_HOST"], 993), (cfg["HMAIL_WEB_HOST"], 443)):
            when = doctor.certificate_expiry(host, port)
            if when is not None:
                expiry.set(when, host=host, port=str(port))

        finished = time.time()
        ran = Metric("hmail_checks_timestamp_seconds", "When the `hmail doctor` checks last completed.").set(finished)
        took = Metric("hmail_checks_duration_seconds", "How long the last run of the checks took.").set(finished - started)
        with self._lock:
            self._checks = [status, expiry, ran, took]

    def check_forever(self, stop: threading.Event) -> None:
        healthy = True
        while not stop.is_set():
            try:
                self.run_checks()
                if not healthy:
                    log("exporter: checks are running again")
                healthy = True
            except Exception as e:  # noqa: BLE001 - keep serving the other metrics whatever a check does
                if healthy:
                    log(f"exporter: could not run the checks, will keep retrying: {type(e).__name__}: {e}")
                healthy = False
            stop.wait(self.interval if healthy else min(self.interval, 60))


def main(argv: list[str]) -> int:
    try:
        exporter = Exporter(dict(os.environ))
        for key in ("HMAIL_DOMAIN", "HMAIL_MAIL_HOST", "HMAIL_WEB_HOST"):
            exporter.cfg[key]
        port = int(os.environ.get("HMAIL_EXPORTER_PORT") or 9105)
    except (KeyError, ValueError) as e:
        log(f"exporter: bad configuration: {e}")
        return 2
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    serve(port, exporter.collect)
    log(f"exporter: serving /metrics on port {port}; checks every {exporter.interval}s; "
        f"sources: {', '.join(exporter.sources)}")
    exporter.check_forever(stop)
    log("exporter: stopped")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
