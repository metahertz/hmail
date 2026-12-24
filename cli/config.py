"""Reads and writes the deployment's ``.env`` file.

The same file is consumed by Docker Compose (variable substitution) and by the
``hmail`` CLI, so it is kept as plain ``KEY=value`` lines with no quoting.
"""

from __future__ import annotations

import os
import secrets
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ENV_PATH = Path(os.environ.get("HMAIL_ENV_FILE", ROOT / ".env"))

# Pinned component versions. `hmail upgrade` is the only thing that should move these.
DEFAULTS = {
    "STALWART_VERSION": "v1.2.4",
    "BULWARK_VERSION": "1.22.0",
    "CADDY_VERSION": "2.11.9",
    # Used by `hmail monitoring setup` when it starts its own Prometheus and Grafana.
    "PROMETHEUS_VERSION": "v3.1.0",
    "GRAFANA_VERSION": "13.2.1",
    "NODE_EXPORTER_VERSION": "v1.8.2",
    "ALERTMANAGER_VERSION": "v0.28.1",
    "HMAIL_RUNTIME": "docker",
    "HMAIL_MGMT_URL": "http://127.0.0.1:8080",
}

# Written in this order so the file stays readable.
ORDER = [
    "HMAIL_DOMAIN", "HMAIL_MAIL_HOST", "HMAIL_WEB_HOST", "HMAIL_EDGE_HOSTS", "HMAIL_ACME_EMAIL",
    "STALWART_VERSION", "BULWARK_VERSION", "CADDY_VERSION",
    "PROMETHEUS_VERSION", "GRAFANA_VERSION", "NODE_EXPORTER_VERSION", "ALERTMANAGER_VERSION",
    "HMAIL_RUNTIME", "HMAIL_MGMT_URL", "HMAIL_MGMT_PORT", "HMAIL_DNS_RESOLVER",
    "HMAIL_EDGE_NETWORK", "HMAIL_EDGE_CONTAINER", "HMAIL_EDGE_IMPORT", "COMPOSE_FILE",
    "HMAIL_FRONT_IP", "HMAIL_FRONT_IP6", "HMAIL_FRONT_ENDPOINT", "HMAIL_FRONT_NET", "HMAIL_FRONT_TRUST", "HMAIL_FRONT_WEB",
    "HMAIL_MONITOR_NETWORK", "HMAIL_RESOLVERS", "HMAIL_GRAFANA_PORT", "HMAIL_ALERT_WEBHOOK",
    "HMAIL_ADMIN_USER", "HMAIL_ADMIN_PASSWORD",
    "HMAIL_WORKER_USER", "HMAIL_WORKER_PASSWORD",
    "HMAIL_SESSION_SECRET", "HMAIL_METRICS_SECRET", "HMAIL_GRAFANA_PASSWORD",
]


class Config(dict):
    """Deployment settings; missing keys fall back to DEFAULTS."""

    def __missing__(self, key):
        if key in DEFAULTS:
            return DEFAULTS[key]
        raise KeyError(f"{key} is not set in {ENV_PATH}; run `hmail init` first")

    @classmethod
    def load(cls, path: Path = ENV_PATH) -> "Config":
        cfg = cls()
        if path.exists():
            for line in path.read_text().splitlines():
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    cfg[k.strip()] = v.strip()
        return cfg

    def save(self, path: Path = ENV_PATH) -> None:
        merged = {**DEFAULTS, **self}
        keys = [k for k in ORDER if k in merged] + sorted(k for k in merged if k not in ORDER)
        body = "# Managed by `hmail`. Contains secrets: keep it out of version control.\n"
        body += "".join(f"{k}={merged[k]}\n" for k in keys)
        tmp = path.with_suffix(".tmp")
        tmp.touch(mode=0o600)
        tmp.write_text(body)
        tmp.chmod(0o600)
        tmp.replace(path)

    @property
    def initialised(self) -> bool:
        return bool(dict.get(self, "HMAIL_ADMIN_PASSWORD"))


def new_secret(nbytes: int = 24) -> str:
    """URL-safe secret with no characters that need quoting in .env or a shell."""
    return secrets.token_urlsafe(nbytes).replace("-", "x").replace("_", "y")
