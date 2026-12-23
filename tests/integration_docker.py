#!/usr/bin/env python3
"""End-to-end check of the Docker Compose stack, as an operator would install it.

Runs the real `./hmail init`, then the same mail checks as the native test plus
the parts only Docker has: TLS mail ports, Caddy in front of the webmail and the
mail server, and a stop/start cycle. Written for CI (.github/workflows/ci.yml).

    python3 tests/integration_docker.py [--keep]

It creates and then DELETES a deployment in this checkout (containers, volumes
and .env), so it refuses to run if .env already exists. Needs Docker with the
Compose plugin and free ports 25, 80, 443, 465, 587, 993, 3000, 4190 and 8080.
`--keep` leaves the stack running afterwards for inspection.
"""

from __future__ import annotations

import base64
import http.client
import imaplib
import json
import os
import smtplib
import socket
import ssl
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

DOMAIN, MAIL_HOST, WEB_HOST = "example.org", "mx.example.org", "mail.example.org"
COMPOSE = ["docker", "compose", "--project-directory", str(ROOT)]
INSECURE = ssl._create_unverified_context()  # self-signed and internal-CA certificates only


def run(*cmd: str, timeout: int = 600) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(cmd, cwd=ROOT, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as e:
        return subprocess.CompletedProcess(cmd, 127, stdout=f"{type(e).__name__}: {e}\n")


def fetch(scheme: str, host: str, path: str, headers: dict | None = None, body: bytes | None = None):
    """GET (or POST `body`) from the local Caddy as if `host` resolved to this machine."""
    raw = socket.create_connection(("127.0.0.1", 443 if scheme == "https" else 80), timeout=30)
    conn = http.client.HTTPConnection(host, timeout=30)
    conn.sock = INSECURE.wrap_socket(raw, server_hostname=host) if scheme == "https" else raw
    try:
        conn.request("POST" if body is not None else "GET", path, body=body, headers=headers or {})
        resp = conn.getresponse()
        return resp.status, resp.headers, resp.read()
    finally:
        conn.close()


def fetch_when_up(scheme: str, host: str, path: str, seconds: float = 120):
    """Retry while Caddy issues its certificate and the upstream starts."""
    deadline = time.monotonic() + seconds
    while True:
        try:
            status, headers, body = fetch(scheme, host, path)
            if status not in (502, 503) or time.monotonic() > deadline:
                return status, headers, body
        except OSError as e:
            if time.monotonic() > deadline:
                return 0, {}, str(e).encode()
        time.sleep(2)


def edge_checks(check, password: str) -> None:
    status, _, body = fetch_when_up("https", WEB_HOST, "/")
    check("webmail is served through Caddy", 200 <= status < 400, f"HTTP {status}: {body[:200]!r}")

    auth = "Basic " + base64.b64encode(f"alice@{DOMAIN}:{password}".encode()).decode()
    status, _, body = fetch("https", MAIL_HOST, "/jmap/session", {"Authorization": auth})
    session = json.loads(body) if status == 200 else {}
    check("JMAP session is reachable through Caddy", session.get("username") == f"alice@{DOMAIN}",
          f"HTTP {status}: {body[:200]!r}")
    # The browser follows these URLs, so they must be the public HTTPS ones.
    api = session.get("apiUrl", "")
    check("JMAP session advertises the public HTTPS URL", api.startswith(f"https://{MAIL_HOST}/"), f"apiUrl={api!r}")

    # The webmail's own server checks a sign-in with the mail server before it
    # keeps it. If it cannot reach the mail server the sign-in still works in
    # the browser, and is gone at the next reload.
    sign_in = json.dumps({"serverUrl": f"https://{MAIL_HOST}", "username": f"alice@{DOMAIN}", "password": password,
                          "slot": 0, "remember": True}).encode()
    status, headers, body = fetch("https", WEB_HOST, "/api/auth/session", body=sign_in,
                                  headers={"Content-Type": "application/json", "Origin": f"https://{WEB_HOST}"})
    cookies = headers.get_all("Set-Cookie") or [] if status == 200 else []
    month = [c for c in cookies if "max-age=2592000" in c.lower()]
    check("the webmail keeps a sign-in for 30 days", status == 200 and bool(month),
          f"HTTP {status}: {body[:300]!r}; cookies: {[c.split('=')[0] + ' ' + c.split(';', 1)[-1] for c in cookies]}")

    status, headers, _ = fetch("http", MAIL_HOST, "/")
    location = headers.get("Location", "")
    check("plain HTTP redirects to HTTPS", status in (301, 308) and location.startswith(f"https://{MAIL_HOST}"),
          f"HTTP {status} Location={location!r}")
    status, _, _ = fetch("http", MAIL_HOST, "/.well-known/acme-challenge/hmail-test")
    check("ACME challenge path reaches Stalwart instead of redirecting", status not in (301, 302, 307, 308, 502),
          f"HTTP {status}")


def mail_port_checks(check, password: str) -> None:
    user = f"alice@{DOMAIN}"
    try:
        with smtplib.SMTP("127.0.0.1", 25, timeout=15) as s:
            code, banner = s.ehlo("ci.example.net")
            check("port 25 answers as the mail host and offers STARTTLS",
                  code == 250 and MAIL_HOST in banner.decode() and s.has_extn("starttls"), f"{code} {banner!r}")
    except (OSError, smtplib.SMTPException) as e:
        check("port 25 answers as the mail host and offers STARTTLS", False, str(e))
    try:
        with smtplib.SMTP("127.0.0.1", 587, timeout=15) as s:
            s.starttls(context=INSECURE)
            s.login(user, password)
        check("port 587 accepts a login after STARTTLS", True)
    except (OSError, smtplib.SMTPException) as e:
        check("port 587 accepts a login after STARTTLS", False, str(e))
    try:
        with smtplib.SMTP_SSL("127.0.0.1", 465, timeout=15, context=INSECURE) as s:
            s.login(user, password)
        check("port 465 accepts a login over implicit TLS", True)
    except (OSError, smtplib.SMTPException) as e:
        check("port 465 accepts a login over implicit TLS", False, str(e))


def container_checks(check) -> None:
    published = run(*COMPOSE, "port", "stalwart", "8080").stdout.strip()
    check("management port is published on loopback only", published == "127.0.0.1:8080", published)
    cid = run(*COMPOSE, "ps", "-q", "stalwart").stdout.strip()
    env = json.loads(run("docker", "inspect", "-f", "{{json .Config.Env}}", cid).stdout or "[]")
    left = [e.split("=", 1)[0] for e in env if e.startswith("STALWART_RECOVERY") and e.split("=", 1)[1]]
    check("no recovery administrator is left in the running container", cid != "" and not left, str(left or "no container"))


def worker_container_checks(check, cfg) -> None:
    """The checks above ran the worker's code in this process; this is the container doing it."""
    from tests import checks
    bob = checks.Snoozer(cfg)
    bob.snooze(int(time.time()) - 1)
    deadline = time.monotonic() + 90
    while bob.state() != "inbox" and time.monotonic() < deadline:
        time.sleep(2)
    check("the worker container wakes a due message", bob.state() == "inbox", f"state={bob.state()!r}")

    seen = run(*COMPOSE, "exec", "-T", "webmail", "sh", "-c",
               "cat /hmail/plugins/hmail-snooze/manifest.json /hmail/admin/policy.json")
    check("the webmail container sees the snooze plugin and its policy",
          seen.returncode == 0 and '"hmail-snooze"' in seen.stdout and "pluginsEnabled" in seen.stdout, seen.stdout[-300:])


def second_domain_checks(check, hmail: list[str]) -> None:
    """`hmail domain add` through the real CLI: the part that reconfigures Caddy."""
    policy = "/.well-known/mta-sts.txt"
    status, _, body = fetch_when_up("https", f"mta-sts.{DOMAIN}", policy)
    check("the MTA-STS policy is served for the primary domain", status == 200 and b"STSv1" in body, f"HTTP {status}")
    added = run(*hmail, "domain", "add", "example.net")
    check("hmail domain add succeeds and prints the new domain's DKIM record",
          added.returncode == 0 and "_domainkey.example.net" in added.stdout, added.stdout[-600:])
    status, _, body = (0, {}, b"")
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:  # Caddy is being recreated with the longer host list
        try:
            status, _, body = fetch("https", "mta-sts.example.net", policy)
            if status == 200:
                break
        except OSError as e:
            body = str(e).encode()
        time.sleep(2)
    check("Caddy serves the new domain's MTA-STS policy", status == 200 and MAIL_HOST.encode() in body,
          f"HTTP {status}: {body[:200]!r}")
    status, _, _ = fetch_when_up("https", WEB_HOST, "/")
    check("the webmail is still served after Caddy was reconfigured", 200 <= status < 400, f"HTTP {status}")


def prom_query(expr: str) -> list:
    """An instant query against the bundled Prometheus, from inside its container."""
    import urllib.parse
    out = run(*COMPOSE, "exec", "-T", "prometheus", "wget", "-qO-",
              "http://localhost:9090/api/v1/query?query=" + urllib.parse.quote(expr))
    try:
        return json.loads(out.stdout)["data"]["result"]
    except (ValueError, KeyError):
        return []


def monitoring_checks(check, hmail: list[str]) -> None:
    """`hmail monitoring setup` through the real CLI: the exporter, Prometheus and Grafana containers."""
    from cli.config import Config
    done = run(*hmail, "monitoring", "setup", timeout=900)
    check("hmail monitoring setup succeeds", done.returncode == 0 and "Monitoring: on" in done.stdout, done.stdout[-800:])
    if done.returncode != 0:
        return
    # Prometheus scrapes every 30 seconds; Caddy and the worker are starting too.
    up = {}
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        up = {r["metric"].get("component"): r["value"][1] for r in prom_query("hmail_up")}
        if up and all(v == "1" for v in up.values()):
            break
        time.sleep(5)
    check("Prometheus scrapes the exporter, which finds the mail server, the worker and Caddy up",
          up == {"stalwart": "1", "worker": "1", "caddy": "1"}, str(up))
    check("the mail server's own metrics arrive", bool(prom_query("stalwart_users")))
    status, _, _ = fetch_when_up("https", WEB_HOST, "/")
    check("the webmail is still served with monitoring on", 200 <= status < 400, f"HTTP {status}")
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline and not prom_query("caddy_http_requests_total"):
        time.sleep(5)
    check("Caddy's request metrics arrive", bool(prom_query("caddy_http_requests_total")))
    check("the host's metrics arrive from the node exporter", bool(prom_query('up{job="node"} == 1')))
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline and not prom_query("hmail_checks_timestamp_seconds"):
        time.sleep(5)
    check("the doctor checks are reported", bool(prom_query('hmail_check_status{kind="dns"}')))
    rules = run(*COMPOSE, "exec", "-T", "prometheus", "wget", "-qO-", "http://localhost:9090/api/v1/rules").stdout
    check("the alert rules are loaded", '"HmailMailServerDown"' in rules and '"HmailDiskSpaceLow"' in rules
          and '"health":"err"' not in rules, rules[:300])

    cfg = Config.load(ROOT / ".env")
    auth = "Basic " + base64.b64encode(f"admin:{cfg['HMAIL_GRAFANA_PASSWORD']}".encode()).decode()
    status, body = 0, b""
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        try:
            conn = http.client.HTTPConnection("127.0.0.1", 3000, timeout=10)
            conn.request("GET", "/api/dashboards/uid/hmail-overview", headers={"Authorization": auth})
            resp = conn.getresponse()
            status, body = resp.status, resp.read()
            conn.close()
            if status == 200:
                break
        except OSError as e:
            body = str(e).encode()
        time.sleep(3)
    check("Grafana serves the h-mail dashboard to its administrator on loopback",
          status == 200 and b'"title":"h-mail"' in body, f"HTTP {status}: {body[:200]!r}")
    published = run(*COMPOSE, "port", "grafana", "3000").stdout.strip()
    check("Grafana is published on loopback only", published == "127.0.0.1:3000", published)

    off = run(*hmail, "monitoring", "off", timeout=600)
    services = run(*COMPOSE, "ps", "--services").stdout.split()
    check("hmail monitoring off removes its containers and keeps the rest",
          off.returncode == 0 and "exporter" not in services and "prometheus" not in services
          and {"stalwart", "webmail", "worker", "caddy"} <= set(services), off.stdout[-400:] + str(services))


def main() -> int:
    keep = "--keep" in sys.argv[1:]
    if (ROOT / ".env").exists():
        print("refusing to run: .env exists, so this checkout holds a deployment and the test would delete it")
        return 2
    # Have Caddy sign with its own CA instead of asking Let's Encrypt for example.org.
    os.environ["HMAIL_CADDY_OPTIONS"] = "local_certs"

    from cli.config import Config
    from cli.runtime import DockerRuntime
    from tests import checks

    report = checks.Report()
    check = report.check
    hmail = [sys.executable, str(ROOT / "hmail")]
    try:
        res = run(*hmail, "init", "--runtime", "docker", "--domain", DOMAIN, "--acme-email", "",
                  "--user", "alice", "--password", checks.PASSWORD, timeout=900)
        print(res.stdout)
        check("hmail init succeeds", res.returncode == 0, f"exit code {res.returncode}")
        if res.returncode == 0:
            cfg = Config.load(ROOT / ".env")
            imap = lambda: imaplib.IMAP4_SSL("127.0.0.1", 993, ssl_context=INSECURE)
            runtime = DockerRuntime(cfg)
            checks.mail_checks(report, cfg, runtime, imap)
            checks.snooze_checks(report, cfg)
            checks.spam_checks(report, cfg, runtime)
            checks.account_checks(report, cfg, runtime)
            checks.submission_checks(report, cfg, runtime)
            worker_container_checks(check, cfg)
            mail_port_checks(check, checks.PASSWORD)
            container_checks(check)
            edge_checks(check, checks.PASSWORD)
            second_domain_checks(check, hmail)

            down, up = run(*hmail, "down"), run(*hmail, "up")
            check("hmail down then up succeeds", down.returncode == 0 and up.returncode == 0, down.stdout + up.stdout)
            listed = run(*hmail, "user", "list").stdout
            check("accounts survive a restart", f"alice@{DOMAIN}" in listed and f"bob@{DOMAIN}" in listed, listed)
            check("mail survives a restart", checks.wait_delivered(imap, 30))
            from cli import bootstrap
            asn = bootstrap.admin_client(cfg).get_singleton("Asn")["@type"]
            check("the IP-table download stays off after a restart", asn == "Disabled", asn)
            status, _, _ = fetch_when_up("https", "mta-sts.example.net", "/.well-known/mta-sts.txt")
            check("the second domain survives a restart", status == 200 and "example.net" in run(*hmail, "domain", "list").stdout,
                  f"HTTP {status}")
            container_checks(check)
            monitoring_checks(check, hmail)
    except Exception as e:  # report it as a failed check so the logs below are still printed
        check("test ran to completion", False, f"{type(e).__name__}: {e}")
    finally:
        if report.failed:
            print("\n--- docker compose ps ---\n" + run(*COMPOSE, "ps", "-a").stdout)
            print("--- docker compose logs (last 150 lines per service) ---\n"
                  + run(*COMPOSE, "logs", "--no-color", "--tail", "150").stdout)
        if not keep:
            run(*COMPOSE, "down", "--volumes", "--remove-orphans")
            (ROOT / ".env").unlink(missing_ok=True)
            (ROOT / "compose.monitoring.yaml").unlink(missing_ok=True)
            import shutil
            shutil.rmtree(ROOT / "monitoring", ignore_errors=True)
    return report.finish()


if __name__ == "__main__":
    sys.exit(main())
