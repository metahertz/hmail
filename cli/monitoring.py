"""Metrics, dashboards and alerts through Prometheus and Grafana.

`hmail monitoring setup` switches on the mail server's metrics endpoint and
adds one service, the exporter (``worker/exporter.py``). It gathers the mail
server's metrics, the other parts' (worker, h-mail's Caddy, a front door's
HAProxy), the delivery queue and every `hmail doctor` check behind a single
address, so a Prometheus needs one scrape target and no password.

Two ways to use it:

* bundled (the default): h-mail also starts its own Prometheus and Grafana,
  with the alert rules and dashboard loaded;
* ``--network <name>``: a Prometheus you already run scrapes the exporter over
  that Docker network. The scrape job, alert rules and dashboard are written
  to ``monitoring/`` for you to add to it.

Everything here is generated into ``compose.monitoring.yaml`` and
``monitoring/``; ``.env`` adds the Compose file through COMPOSE_FILE.
"""

from __future__ import annotations

import ipaddress
import json
from pathlib import Path

from . import edge, front
from .config import ROOT, Config
from .stalwart import Stalwart, StalwartError

COMPOSE_NAME = "compose.monitoring.yaml"
DIR = ROOT / "monitoring"
METRICS_USER = "prometheus"
JOB = "hmail"
EXPORTER_PORT, WORKER_PORT, CADDY_PORT = 9105, 9102, 9180
# What the exporter reads from the mail server, as h-mail's service account:
# the expected DNS records, whether a relay is in use, the delivery queue and
# the state of background tasks. All read-only.
READ_PERMISSIONS = ("sysDomainGet", "sysDomainQuery", "sysMtaRouteGet", "sysMtaRouteQuery",
                    "sysMtaOutboundStrategyGet", "sysQueuedMessageGet", "sysQueuedMessageQuery",
                    "sysTaskGet", "sysTaskQuery")


# -- the mail server ---------------------------------------------------------

def enable(server: Stalwart, secret: str) -> None:
    """Serve the mail server's metrics at /metrics/prometheus, behind a password."""
    server.update("Metrics", "singleton", {"prometheus": {
        "@type": "Enabled", "authUsername": METRICS_USER, "authSecret": {"@type": "Value", "secret": secret}}})
    server.reload_settings()


def disable(server: Stalwart) -> None:
    server.update("Metrics", "singleton", {"prometheus": {"@type": "Disabled"}})
    server.reload_settings()


def grant(server: Stalwart, worker_user: str) -> None:
    """Let the service account read what the exporter reports on. Keeps what it may already do."""
    account = next((a for a in server.get("Account")
                    if (a.get("emailAddress") or "").lower() == worker_user.lower()), None)
    if account is None:
        raise StalwartError(f"the service account {worker_user} does not exist on the mail server")
    current = account.get("permissions") or {}
    allowed = dict(current.get("enabledPermissions") or {})
    if all(allowed.get(p) for p in READ_PERMISSIONS):
        return
    allowed.update({p: True for p in READ_PERMISSIONS})
    server.update("Account", account["id"], {"permissions": {
        "@type": "Merge", "disabledPermissions": current.get("disabledPermissions") or {},
        "enabledPermissions": allowed}})


# -- state -------------------------------------------------------------------

def get(cfg: Config) -> dict | None:
    """How monitoring is set up, from `.env`, or None."""
    if not cfg.get("HMAIL_METRICS_SECRET"):
        return None
    network = cfg.get("HMAIL_MONITOR_NETWORK") or None
    return {"network": network, "bundled": network is None,
            "grafana_port": int(cfg.get("HMAIL_GRAFANA_PORT") or 3000),
            "webhook": cfg.get("HMAIL_ALERT_WEBHOOK") or None,
            "target": f"hmail-exporter-1:{EXPORTER_PORT}" if network else f"exporter:{EXPORTER_PORT}"}


def sources(cfg: Config) -> dict[str, str]:
    """The other parts whose metrics the exporter passes on."""
    found = {"worker": f"http://worker:{WORKER_PORT}/metrics"}
    if not edge.enabled(cfg):
        found["caddy"] = f"http://caddy:{CADDY_PORT}/metrics"
    door = front.get(cfg)
    if door:
        found["front"] = f"http://{door['vps']}:{front.METRICS_PORT}/metrics"
    return found


def host_resolvers(paths: tuple[str, ...] = ("/etc/resolv.conf", "/run/systemd/resolve/resolv.conf")) -> list[str]:
    """This machine's DNS resolvers that a container can reach too (so none on loopback).

    The exporter must not ask Docker's built-in resolver, which answers for
    container names: the mail server's container is named after the mail
    hostname, so the checks would test the container instead of the public
    address. systemd-resolved's stub listens on loopback; its second file lists
    the resolvers behind it."""
    from .dnsutil import system_resolvers
    for path in paths:
        found = []
        for server in system_resolvers(path):
            try:
                if not ipaddress.ip_address(server.split("%")[0]).is_loopback:
                    found.append(server)
            except ValueError:
                pass
        if found:
            return found
    return []


def compose_files(cfg: Config, *, on: bool) -> str:
    """The COMPOSE_FILE value with the monitoring file added or removed."""
    files = [f for f in (cfg.get("COMPOSE_FILE") or "compose.yaml").split(":") if f and f != COMPOSE_NAME]
    return ":".join(files + ([COMPOSE_NAME] if on else []))


# -- generated files -----------------------------------------------------------

def compose_text(cfg: Config) -> str:
    state = get(cfg)
    shared_edge = edge.enabled(cfg)
    listed = ",".join(f"{name}={url}" for name, url in sources(cfg).items())
    # The exporter looks names up at HMAIL_RESOLVERS, not at Docker's resolver,
    # which knows the mail hostname as a container: the checks must see what
    # the world sees.
    exporter_networks = ["metrics"]
    extra_network = ""
    if state["network"]:
        if shared_edge and state["network"] == cfg["HMAIL_EDGE_NETWORK"]:
            exporter_networks.append("edge")
        else:
            exporter_networks.append("scrape")
            extra_network = f"  scrape:\n    name: {state['network']}\n    external: true\n"
    joins = "".join(f"  {service}:\n    networks: [metrics]\n\n"
                    for service in ["stalwart", "worker"] + ([] if shared_edge else ["caddy"]))
    text = f"""\
# Written by `hmail monitoring setup`; `.env` adds it through COMPOSE_FILE.
# See cli/monitoring.py. Do not edit: the command rewrites it.

name: hmail

services:
{joins}  # One address for Prometheus to scrape: the mail server's metrics, the other
  # parts' metrics, the delivery queue and the `hmail doctor` checks.
  exporter:
    image: hmail-worker:local
    build:
      context: .
      dockerfile: worker/Dockerfile
    command: ["python", "-m", "worker.exporter"]
    restart: unless-stopped
    environment:
      HMAIL_STALWART_URL: http://stalwart:8080
      HMAIL_WORKER_USER: ${{HMAIL_WORKER_USER}}
      HMAIL_WORKER_PASSWORD: ${{HMAIL_WORKER_PASSWORD}}
      HMAIL_METRICS_USER: {METRICS_USER}
      HMAIL_METRICS_SECRET: ${{HMAIL_METRICS_SECRET}}
      HMAIL_DOMAIN: ${{HMAIL_DOMAIN}}
      HMAIL_MAIL_HOST: ${{HMAIL_MAIL_HOST}}
      HMAIL_WEB_HOST: ${{HMAIL_WEB_HOST}}
      HMAIL_FRONT_IP: ${{HMAIL_FRONT_IP:-}}
      HMAIL_FRONT_IP6: ${{HMAIL_FRONT_IP6:-}}
      HMAIL_FRONT_ENDPOINT: ${{HMAIL_FRONT_ENDPOINT:-}}
      HMAIL_FRONT_NET: ${{HMAIL_FRONT_NET:-}}
      HMAIL_FRONT_WEB: ${{HMAIL_FRONT_WEB:-}}
      HMAIL_FRONT_TRUST: ${{HMAIL_FRONT_TRUST:-}}
      HMAIL_RESOLVERS: ${{HMAIL_RESOLVERS}}
      HMAIL_EXPORTER_SOURCES: "{listed}"
    depends_on: [stalwart]
    networks: [{", ".join(exporter_networks)}]
"""
    volumes = ""
    if state["bundled"]:
        alertmanager = ""
        if state["webhook"]:
            alertmanager = """
  alertmanager:
    image: prom/alertmanager:${ALERTMANAGER_VERSION}
    restart: unless-stopped
    command: ["--config.file=/etc/alertmanager/alertmanager.yml", "--storage.path=/alertmanager"]
    volumes:
      - ./monitoring/alertmanager.yml:/etc/alertmanager/alertmanager.yml:ro
      - alertmanager-data:/alertmanager
    networks: [metrics]
"""
            volumes += "  alertmanager-data:\n"
        text += f"""
  prometheus:
    image: prom/prometheus:${{PROMETHEUS_VERSION}}
    restart: unless-stopped
    command:
      - --config.file=/etc/prometheus/prometheus.yml
      - --storage.tsdb.path=/prometheus
      - --storage.tsdb.retention.time=${{HMAIL_METRICS_RETENTION:-30d}}
      # A cap on size as well: the mail lives on the same disk.
      - --storage.tsdb.retention.size=${{HMAIL_METRICS_RETENTION_SIZE:-4GB}}
    volumes:
      - ./monitoring/prometheus.yml:/etc/prometheus/prometheus.yml:ro
      - ./monitoring/alerts.yml:/etc/prometheus/alerts.yml:ro
      - prometheus-data:/prometheus
    depends_on: [exporter]
    networks: [metrics]

  # The host's CPU, memory and, above all, disk.
  node-exporter:
    image: prom/node-exporter:${{NODE_EXPORTER_VERSION}}
    restart: unless-stopped
    command:
      - --path.rootfs=/host
      - --collector.filesystem.mount-points-exclude=^/(sys|proc|dev|host|etc|var/lib/docker/.+)($$|/)
    volumes:
      - /:/host:ro,rslave
    pid: host
    networks: [metrics]

  grafana:
    image: grafana/grafana:${{GRAFANA_VERSION}}
    restart: unless-stopped
    environment:
      GF_SECURITY_ADMIN_USER: admin
      GF_SECURITY_ADMIN_PASSWORD: ${{HMAIL_GRAFANA_PASSWORD}}
      GF_USERS_ALLOW_SIGN_UP: "false"
      # Nothing is reported to, or fetched from, Grafana Labs.
      GF_ANALYTICS_REPORTING_ENABLED: "false"
      GF_ANALYTICS_CHECK_FOR_UPDATES: "false"
      GF_ANALYTICS_CHECK_FOR_PLUGIN_UPDATES: "false"
      GF_NEWS_NEWS_FEED_ENABLED: "false"
      GF_DASHBOARDS_DEFAULT_HOME_DASHBOARD_PATH: /var/lib/grafana/dashboards/hmail.json
    ports:
      # Loopback only. Reach it with `ssh -L {state['grafana_port']}:127.0.0.1:{state['grafana_port']} <server>`.
      - "127.0.0.1:{state['grafana_port']}:3000"
    volumes:
      - ./monitoring/grafana/provisioning:/etc/grafana/provisioning:ro
      - ./monitoring/grafana/dashboards:/var/lib/grafana/dashboards:ro
      - grafana-data:/var/lib/grafana
    depends_on: [prometheus]
    networks: [metrics]
{alertmanager}"""
        volumes += "  prometheus-data:\n  grafana-data:\n"
    if volumes:
        text += f"\nvolumes:\n{volumes}"
    text += f"\nnetworks:\n  metrics:\n{extra_network}"
    return text


def scrape_job(target: str) -> str:
    """The scrape job, as an entry for a Prometheus's ``scrape_configs``."""
    return f"""\
  - job_name: {JOB}
    # The exporter fetches from the mail server and the other parts as it answers.
    scrape_timeout: 20s
    static_configs:
      - targets: ["{target}"]
"""


def prometheus_yml(cfg: Config) -> str:
    """Configuration for the bundled Prometheus."""
    state = get(cfg)
    alerting = ("alerting:\n  alertmanagers:\n    - static_configs:\n        - targets: [\"alertmanager:9093\"]\n\n"
                if state["webhook"] else "")
    return f"""\
# Written by `hmail monitoring setup`.
global:
  scrape_interval: 30s
  evaluation_interval: 30s

rule_files:
  - /etc/prometheus/alerts.yml

{alerting}scrape_configs:
{scrape_job(state["target"])}
  - job_name: node
    static_configs:
      - targets: ["node-exporter:9100"]

  - job_name: prometheus
    static_configs:
      - targets: ["localhost:9090"]
"""


def alertmanager_yml(webhook: str) -> str:
    return f"""\
# Written by `hmail monitoring setup --alert-webhook`. Every alert, and its
# resolution, is posted to one URL in Alertmanager's webhook format.
route:
  receiver: webhook
  group_by: [alertname]
  group_wait: 30s
  group_interval: 5m
  repeat_interval: 12h

receivers:
  - name: webhook
    webhook_configs:
      - url: "{webhook}"
        send_resolved: true
"""


_RULES = """\
# h-mail alert rules. Written by `hmail monitoring setup`.
#
# Deliberately few: each is something to act on. They rest on the exporter's
# metrics (job "hmail"); see the monitoring section of the README.

groups:
  - name: hmail
    rules:
      - alert: HmailExporterDown
        expr: up{job="hmail"} == 0 or absent(up{job="hmail"})
        for: 5m
        labels:
          severity: critical
        annotations:
          summary: "h-mail's metrics cannot be scraped"
          description: "Every other h-mail alert is blind while this is true. Check the `exporter` container."

      - alert: HmailMailServerDown
        expr: hmail_up{component="stalwart"} == 0
        for: 3m
        labels:
          severity: critical
        annotations:
          summary: "The mail server is not answering"
          description: "No mail is accepted, delivered or readable. Check: docker compose logs stalwart"

      - alert: HmailFrontDoorDown
        expr: hmail_up{component="front"} == 0
        for: 5m
        labels:
          severity: critical
        annotations:
          summary: "The front door cannot be reached through the tunnel"
          description: "Mail from outside is not arriving and outgoing mail is not leaving. Check wg-quick@hmailfront here, and WireGuard and hmail-front-proxy on the VPS."

      - alert: HmailComponentDown
        expr: hmail_up{component!~"stalwart|front"} == 0
        for: 10m
        labels:
          severity: warning
        annotations:
          summary: "h-mail's {{ $labels.component }} is not answering"
          description: "Its metrics could not be fetched for 10 minutes. Check: docker compose ps"

      - alert: HmailUnreachable
        expr: hmail_check_status{kind="reach"} == 2
        for: 10m
        labels:
          severity: critical
        annotations:
          summary: "{{ $labels.check }} is failing"
          description: "A public mail or web port does not answer, or its certificate is not valid. Run `hmail doctor` for the reason."

      - alert: HmailCheckFailing
        expr: hmail_check_status{kind!="reach"} == 2
        for: 30m
        labels:
          severity: warning
        annotations:
          summary: "hmail doctor: {{ $labels.check }} is failing"
          description: "DNS, reverse DNS, the blocklist or outgoing port 25. Mail may be refused or filed as spam elsewhere. Run `hmail doctor` for the reason."

      - alert: HmailChecksNotRunning
        expr: time() - hmail_checks_timestamp_seconds > 3600 or absent(hmail_checks_timestamp_seconds)
        for: 15m
        labels:
          severity: warning
        annotations:
          summary: "The `hmail doctor` checks have not completed for an hour"
          description: "The check alerts are blind until they do. Check: docker compose logs exporter"

      - alert: HmailCertificateExpiring
        expr: hmail_certificate_expiry_timestamp_seconds - time() < 14 * 86400
        for: 1h
        labels:
          severity: warning
        annotations:
          summary: "The certificate on {{ $labels.host }}:{{ $labels.port }} expires in {{ $value | humanizeDuration }}"
          description: "It should have been renewed by now. A stalled renewal shows as HmailTaskStalled."

      - alert: HmailCertificateExpiringSoon
        expr: hmail_certificate_expiry_timestamp_seconds - time() < 3 * 86400
        for: 10m
        labels:
          severity: critical
        annotations:
          summary: "The certificate on {{ $labels.host }}:{{ $labels.port }} expires in {{ $value | humanizeDuration }}"
          description: "Mail apps and other mail servers will start refusing this server."

      - alert: HmailTaskStalled
        expr: hmail_tasks_stalled > 0
        for: 1h
        labels:
          severity: warning
        annotations:
          summary: "A {{ $labels.type }} task on the mail server is stalled"
          description: "The mail server has stopped retrying it for now. For AcmeRenewal, check that every hostname of the certificate resolves, then see the admin interface under Tasks."

      - alert: HmailQueueBacklog
        expr: hmail_queue_messages > 25
        for: 1h
        labels:
          severity: warning
        annotations:
          summary: "{{ $value }} messages are waiting to be delivered"
          description: "Outgoing mail is not leaving as fast as it arrives. Check outbound port 25, the relay or the front door, and the blocklist checks."

      - alert: HmailBounces
        expr: increase(stalwart_delivery_dsn_perm_fail_total[1h]) > 5
        labels:
          severity: warning
        annotations:
          summary: "{{ $value | printf \\"%.0f\\" }} outgoing messages were refused for good in the last hour"
          description: "A few are normal (mistyped addresses). Many at once usually means other servers are rejecting this one: run `hmail doctor`."

      - alert: HmailLoginFailures
        expr: increase(stalwart_auth_failed_total[15m]) > 100
        labels:
          severity: warning
        annotations:
          summary: "{{ $value | printf \\"%.0f\\" }} failed logins in 15 minutes"
          description: "Someone is guessing passwords, or an app has a stale one. The mail server bans repeat offenders by itself."

      - alert: HmailStorageErrors
        expr: |
          increase(stalwart_store_rocksdb_error_total[15m]) > 0
            or increase(stalwart_store_data_corruption_total[15m]) > 0
            or increase(stalwart_store_filesystem_error_total[15m]) > 0
        labels:
          severity: critical
        annotations:
          summary: "The mail server reported storage errors"
          description: "Check free disk space first, then: docker compose logs stalwart"

      - alert: HmailSnoozeStalled
        expr: time() - hmail_snooze_last_success_timestamp_seconds > 900
        for: 10m
        labels:
          severity: warning
        annotations:
          summary: "Snoozed mail is not being returned to the Inbox"
          description: "The worker has not completed a pass for 15 minutes. Check: docker compose logs worker"
"""

_HOST_RULES = """
  # The machine itself, from the bundled node exporter.
  - name: hmail-host
    rules:
      - alert: HmailDiskSpaceLow
        expr: |
          100 * node_filesystem_avail_bytes{mountpoint="/",fstype!~"tmpfs|overlay"}
            / node_filesystem_size_bytes{mountpoint="/",fstype!~"tmpfs|overlay"} < 15
        for: 15m
        labels:
          severity: warning
        annotations:
          summary: "Less than 15% of the disk is free"
          description: "{{ $value | printf \\"%.1f\\" }}% free. A full disk stops all mail."

      - alert: HmailDiskSpaceCritical
        expr: |
          100 * node_filesystem_avail_bytes{mountpoint="/",fstype!~"tmpfs|overlay"}
            / node_filesystem_size_bytes{mountpoint="/",fstype!~"tmpfs|overlay"} < 5
        for: 5m
        labels:
          severity: critical
        annotations:
          summary: "Less than 5% of the disk is free"
          description: "The mail server will start refusing mail. Free space now."

      - alert: HmailDiskFillingFast
        expr: predict_linear(node_filesystem_avail_bytes{mountpoint="/",fstype!~"tmpfs|overlay"}[6h], 48 * 3600) < 0
        for: 1h
        labels:
          severity: warning
        annotations:
          summary: "The disk is on course to fill within 48 hours"
          description: "Going by the last 6 hours of growth."

      - alert: HmailMemoryPressure
        expr: 100 * (1 - node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes) > 92
        for: 15m
        labels:
          severity: warning
        annotations:
          summary: "Memory is over 92% used"
          description: "{{ $value | printf \\"%.0f\\" }}% in use for 15 minutes."
"""


def alert_rules(*, host: bool) -> str:
    """The alert rules. `host` adds disk and memory rules for the bundled node exporter."""
    return _RULES + (_HOST_RULES if host else "")


# -- the Grafana dashboard -------------------------------------------------------

_DS = {"type": "prometheus", "uid": "${datasource}"}


def _panel(kind: str, title: str, x: int, y: int, w: int, h: int, targets: list[tuple[str, str]], **extra) -> dict:
    query = extra.pop("target", {})
    return {"type": kind, "title": title, "datasource": _DS, "gridPos": {"x": x, "y": y, "w": w, "h": h},
            "targets": [{"refId": chr(65 + i), "expr": expr, "legendFormat": legend, "datasource": _DS, **query}
                        for i, (expr, legend) in enumerate(targets)],
            **extra}


def _stat(title: str, x: int, expr: str, *, unit: str = "none", steps: list, mappings: list | None = None) -> dict:
    return _panel("stat", title, x, 0, 4, 4, [(expr, "")],
                  options={"reduceOptions": {"calcs": ["lastNotNull"]}, "colorMode": "background", "graphMode": "none"},
                  fieldConfig={"defaults": {"unit": unit, "mappings": mappings or [], "noValue": "n/a",
                                            "thresholds": {"mode": "absolute", "steps": [
                                                {"color": c, "value": v} for c, v in steps]}}, "overrides": []})


def _series(title: str, x: int, y: int, targets: list[tuple[str, str]], *, unit: str = "short", w: int = 12) -> dict:
    return _panel("timeseries", title, x, y, w, 8, targets,
                  fieldConfig={"defaults": {"unit": unit, "min": 0, "custom": {"fillOpacity": 10, "showPoints": "never"}},
                               "overrides": []},
                  options={"legend": {"displayMode": "list", "placement": "bottom"}, "tooltip": {"mode": "multi"}})


def dashboard() -> dict:
    up_down = [{"type": "value", "options": {"0": {"text": "DOWN"}, "1": {"text": "UP"}}}]
    bad_if_any = [("green", None), ("red", 1)]
    per_minute = lambda metric: f"60 * rate({metric}[$__rate_interval])"  # noqa: E731
    panels = [
        _stat("Mail server", 0, 'hmail_up{component="stalwart"}', steps=[("red", None), ("green", 1)], mappings=up_down),
        _stat("Checks failing", 4, "count(hmail_check_status == 2) or vector(0)", steps=bad_if_any),
        _stat("Parts not answering", 8, "count(hmail_up == 0) or vector(0)", steps=bad_if_any),
        _stat("Delivery queue", 12, "hmail_queue_messages", steps=[("green", None), ("orange", 10), ("red", 25)]),
        _stat("Certificate expires in", 16, "min(hmail_certificate_expiry_timestamp_seconds) - time()", unit="s",
              steps=[("red", None), ("orange", 3 * 86400), ("green", 14 * 86400)]),
        _stat("Mailboxes", 20, "stalwart_users", steps=[("blue", None)]),
        _panel("table", "Checks needing attention (1 warning, 2 failure)", 0, 4, 12, 8,
               [("hmail_check_status > 0", "")], target={"instant": True, "format": "table"},
               transformations=[{"id": "organize", "options": {
                   "excludeByName": {"Time": True, "__name__": True, "instance": True, "job": True, "host": True},
                   "renameByName": {"check": "Check", "kind": "Group", "Value": "Status"}}}],
               fieldConfig={"defaults": {"noValue": "All checks pass"}, "overrides": []}),
        _series("Parts answering (1 up, 0 down)", 12, 4, [("hmail_up", "{{component}}")]),
        _series("Mail per minute", 0, 12, [
            (per_minute("stalwart_queue_message_queued_total"), "accepted"),
            (per_minute("stalwart_delivery_completed_total"), "delivered"),
            (per_minute("stalwart_delivery_dsn_perm_fail_total"), "refused for good"),
            (per_minute("stalwart_message_ingest_spam_total"), "filed as spam")]),
        _series("Delivery queue", 12, 12, [("hmail_queue_messages", "messages waiting")]),
        _series("Open connections", 0, 20, [
            ("stalwart_smtp_active_connections", "SMTP in"), ("stalwart_delivery_active_connections", "SMTP out"),
            ("stalwart_imap_active_connections", "IMAP"), ("stalwart_http_active_connections", "HTTP")]),
        _series("Logins per minute", 12, 20, [
            (per_minute("stalwart_auth_success_total"), "successful"), (per_minute("stalwart_auth_failed_total"), "failed")]),
        _series("Incoming mail failing sender checks, per minute", 0, 28, [
            (per_minute("stalwart_smtp_spf_from_fail_total"), "SPF"), (per_minute("stalwart_smtp_dkim_fail_total"), "DKIM"),
            (per_minute("stalwart_smtp_dmarc_fail_total"), "DMARC"), (per_minute("stalwart_smtp_iprev_fail_total"), "reverse DNS")]),
        _series("Addresses banned or blocked, per hour", 12, 28, [
            ('sum by (__name__) (increase({__name__=~"stalwart_security_.+_total"}[1h]))', "{{__name__}}")]),
        _series("Time from accepting a message to delivering it (95th percentile)", 0, 36, [
            ("histogram_quantile(0.95, sum by (le) (rate(stalwart_delivery_total_time_seconds_bucket[15m])))", "p95")], unit="s"),
        _series("Oldest message in the queue", 12, 36, [("hmail_queue_oldest_message_age_seconds", "age")], unit="s"),
        _series("Mail server memory", 0, 44, [("stalwart_server_memory_bytes", "memory")], unit="bytes"),
        _series("Front door: connections per minute, by port", 12, 44, [
            ('60 * rate(haproxy_frontend_connections_total{proxy=~"port.+"}[$__rate_interval])', "{{proxy}}")]),
        _series("Snoozed messages returned to the Inbox, per hour", 0, 52, [
            ("increase(hmail_snooze_woken_total[1h])", "returned")]),
        _series("Days until each certificate expires", 12, 52, [
            ("(hmail_certificate_expiry_timestamp_seconds - time()) / 86400", "{{host}}:{{port}}")]),
    ]
    for number, panel in enumerate(panels, 1):
        panel["id"] = number
    return {"uid": "hmail-overview", "title": "h-mail", "tags": ["h-mail"], "schemaVersion": 39, "version": 1,
            "editable": True, "refresh": "1m", "time": {"from": "now-24h", "to": "now"}, "timezone": "browser",
            "templating": {"list": [{"name": "datasource", "label": "Data source", "type": "datasource",
                                     "query": "prometheus", "current": {}, "hide": 0}]},
            "annotations": {"list": []}, "links": [], "panels": panels}


_DATASOURCE = """\
apiVersion: 1

datasources:
  - name: Prometheus
    uid: hmail-prometheus
    type: prometheus
    access: proxy
    url: http://prometheus:9090
    isDefault: true
    jsonData:
      timeInterval: 30s
"""

_PROVIDER = """\
apiVersion: 1

providers:
  - name: hmail
    type: file
    disableDeletion: true
    allowUiUpdates: false
    options:
      path: /var/lib/grafana/dashboards
"""


def files(cfg: Config) -> dict[str, str]:
    """Every generated file, by path relative to the checkout."""
    state = get(cfg)
    board = json.dumps(dashboard(), indent=2) + "\n"
    out = {COMPOSE_NAME: compose_text(cfg), "monitoring/alerts.yml": alert_rules(host=state["bundled"])}
    if state["bundled"]:
        out.update({"monitoring/prometheus.yml": prometheus_yml(cfg),
                    "monitoring/grafana/provisioning/datasources/hmail.yml": _DATASOURCE,
                    "monitoring/grafana/provisioning/dashboards/hmail.yml": _PROVIDER,
                    "monitoring/grafana/dashboards/hmail.json": board})
        if state["webhook"]:
            out["monitoring/alertmanager.yml"] = alertmanager_yml(state["webhook"])
    else:
        out.update({"monitoring/scrape-job.yml": scrape_job(state["target"]), "monitoring/dashboard.json": board})
    return out


def write(cfg: Config, root: Path = ROOT) -> list[Path]:
    written = []
    for name, text in files(cfg).items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        written.append(path)
    return written


def describe(cfg: Config) -> str:
    state = get(cfg)
    if not state:
        return "Monitoring: off. `hmail monitoring setup` switches it on."
    parts = ", ".join(["the mail server"] + [{"worker": "the worker", "caddy": "Caddy",
                                              "front": "the front door's HAProxy"}[n] for n in sources(cfg)])
    lines = [f"Monitoring: on. The exporter reports on {parts}, the delivery queue and the `hmail doctor` checks."]
    if state["bundled"]:
        port = state["grafana_port"]
        lines += [f"  Grafana: http://127.0.0.1:{port}/ on this server (user admin, password HMAIL_GRAFANA_PASSWORD in .env).",
                  f"  From elsewhere: ssh -L {port}:127.0.0.1:{port} <this server>, then open the same address.",
                  "  Alerts: " + (f"posted to {state['webhook']}" if state["webhook"] else
                                  "shown in Grafana and Prometheus only; `--alert-webhook <url>` has them sent somewhere.")]
    else:
        lines += [f"  Scraped by your Prometheus over the Docker network {state['network']}, at {state['target']}.",
                  "  Add to it, from monitoring/: scrape-job.yml (under scrape_configs), alerts.yml (a rule file),",
                  "  and import dashboard.json into Grafana."]
    return "\n".join(lines)
