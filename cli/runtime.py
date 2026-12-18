"""How the stack's processes are started and stopped.

``DockerRuntime`` is the product path (Docker Compose). ``NativeRuntime`` runs
the Stalwart release binary directly on unprivileged ports; it exists so the
bootstrap flow can be developed and tested on machines without Docker.
"""

from __future__ import annotations

import io
import json
import os
import platform
import re
import shutil
import signal
import subprocess
import tarfile
import time
import urllib.request
from pathlib import Path

from .config import ROOT, Config


class RuntimeError_(RuntimeError):
    pass


class Runtime:
    name = "base"

    def __init__(self, cfg: Config):
        self.cfg = cfg

    # Stalwart is started three ways during setup:
    #   first start, no config  -> bootstrap mode (only the Bootstrap object is writable)
    #   recovery=True           -> recovery mode (management API only, no mail listeners)
    #   recovery=False          -> normal operation
    # `recovery_admin` ("user:pass") is a temporary fallback administrator. It is
    # only ever passed during `hmail init` and recovery, never in normal operation.
    def start_stalwart(self, *, recovery: bool = False, recovery_admin: str | None = None) -> None:
        raise NotImplementedError

    def stop_stalwart(self) -> None:
        raise NotImplementedError

    def up(self) -> None:
        """Start every service in normal mode."""
        raise NotImplementedError

    def down(self) -> None:
        raise NotImplementedError

    def bootstrap_overrides(self) -> dict:
        """Runtime-specific fields merged into the Bootstrap object."""
        return {}

    def listeners(self) -> dict[str, dict]:
        raise NotImplementedError

    def settings_overrides(self) -> list[dict]:
        """Extra plan ops applied after the shared settings plan."""
        return []

    def adapt_defaults(self, server) -> None:
        """Last setup step, for changes that depend on reading the server's defaults."""

    def refresh_edge(self) -> None:
        """Make the HTTPS front end serve the hostnames now listed in HMAIL_EDGE_HOSTS."""


def _listener(name: str, protocol: str, port: int, *, tls: bool, implicit: bool = False) -> dict:
    return {"name": name, "protocol": protocol, "bind": {f"[::]:{port}": True},
            "useTls": tls, "implicitTls": implicit}


class DockerRuntime(Runtime):
    name = "docker"
    SMTP_PORT, SUBMISSION_PORT = 25, 587

    def __init__(self, cfg: Config):
        super().__init__(cfg)
        if shutil.which("docker") is None:
            raise RuntimeError_("docker is not installed or not on PATH")
        probe = subprocess.run(["docker", "compose", "version"], capture_output=True)
        if probe.returncode == 0:
            self._compose = ["docker", "compose"]
        elif shutil.which("docker-compose"):
            self._compose = ["docker-compose"]
        else:
            raise RuntimeError_("Docker Compose v2 is required (the `docker compose` plugin)")

    def _run(self, *args: str, env: dict | None = None) -> None:
        cmd = [*self._compose, "--project-directory", str(ROOT), *args]
        res = subprocess.run(cmd, env={**os.environ, **(env or {})})
        if res.returncode != 0:
            raise RuntimeError_(f"`{' '.join(cmd)}` failed with exit code {res.returncode}")

    def start_stalwart(self, *, recovery=False, recovery_admin=None):
        env = {"HMAIL_RECOVERY_MODE": "1" if recovery else "", "HMAIL_RECOVERY_ADMIN": recovery_admin or ""}
        self._run("up", "-d", "--force-recreate", "stalwart", env=env)

    def stop_stalwart(self):
        self._run("stop", "stalwart")

    def up(self):
        # --build: the worker image is built from this checkout, so an updated
        # checkout takes effect on the next `hmail up`.
        # --remove-orphans: services of a feature that was switched off (monitoring).
        self._run("up", "-d", "--build", "--force-recreate", "--remove-orphans",
                  env={"HMAIL_RECOVERY_MODE": "", "HMAIL_RECOVERY_ADMIN": ""})

    def down(self):
        self._run("down")

    def refresh_edge(self):
        # Compose recreates only the container whose configuration changed: Caddy
        # (its environment), or behind a shared proxy Stalwart (its labels).
        service = "stalwart" if self.cfg.get("HMAIL_EDGE_NETWORK") else "caddy"
        self._run("up", "-d", "--no-deps", service, env={"HMAIL_RECOVERY_MODE": "", "HMAIL_RECOVERY_ADMIN": ""})

    def bootstrap_overrides(self):
        return {"tracer": {"@type": "Stdout", "enable": True, "level": "info", "ansi": False}}

    def listeners(self):
        # Port 443 is deliberately absent: Caddy owns HTTPS and proxies to 8080.
        return {
            "smtp": _listener("smtp", "smtp", 25, tls=True),
            "submissions": _listener("submissions", "smtp", 465, tls=True, implicit=True),
            "submission": _listener("submission", "smtp", 587, tls=True),
            "imaps": _listener("imaps", "imap", 993, tls=True, implicit=True),
            "sieve": _listener("sieve", "manageSieve", 4190, tls=True),
            "http": _listener("http", "http", 8080, tls=False),
        }

    def settings_overrides(self):
        # One trusted proxy (Caddy) sits in front of the HTTP listener.
        return [{"@type": "update", "object": "Http",
                 "value": {"clientIpSource": "xForwardedFor", "forwardedHops": 1}}]


class NativeRuntime(Runtime):
    """Development only: plain-text listeners on high ports, no proxy, no TLS."""

    name = "native"
    HTTP_PORT, SMTP_PORT, SUBMISSION_PORT, IMAP_PORT = 18080, 2525, 2587, 2143

    def __init__(self, cfg: Config):
        super().__init__(cfg)
        self.dir = Path(os.environ.get("HMAIL_NATIVE_DIR", ROOT / ".dev" / "native"))
        self.bin = self.dir / "bin" / "stalwart"
        self.pidfile = self.dir / "stalwart.pid"

    def _ensure_binary(self) -> None:
        if self.bin.exists():
            return
        arch = {"x86_64": "x86_64", "aarch64": "aarch64", "arm64": "aarch64"}.get(platform.machine())
        if arch is None or platform.system() != "Linux":
            raise RuntimeError_("the native dev runtime supports Linux x86_64/aarch64 only")
        version = self.cfg["STALWART_VERSION"]
        url = (f"https://github.com/stalwartlabs/stalwart/releases/download/{version}/"
               f"stalwart-{arch}-unknown-linux-musl.tar.gz")
        print(f"Downloading Stalwart {version} ...")
        with urllib.request.urlopen(url, timeout=300) as resp:
            data = resp.read()
        with tarfile.open(fileobj=io.BytesIO(data)) as tf:
            member = next(m for m in tf.getmembers() if m.name.rsplit("/", 1)[-1] == "stalwart")
            self.bin.parent.mkdir(parents=True, exist_ok=True)
            self.bin.write_bytes(tf.extractfile(member).read())
        self.bin.chmod(0o755)

    def start_stalwart(self, *, recovery=False, recovery_admin=None):
        self.stop_stalwart()
        self._ensure_binary()
        for sub in ("etc", "data", "logs"):
            (self.dir / sub).mkdir(parents=True, exist_ok=True)
        env = {**os.environ,
               "STALWART_RECOVERY_MODE_PORT": str(self.HTTP_PORT),
               "STALWART_RECOVERY_MODE_BIND": "127.0.0.1",
               "STALWART_PUBLIC_URL": self.cfg["HMAIL_MGMT_URL"]}
        if self.cfg.get("HMAIL_MAIL_HOST"):
            env["STALWART_HOSTNAME"] = self.cfg["HMAIL_MAIL_HOST"]
        if recovery:
            env["STALWART_RECOVERY_MODE"] = "1"
        if recovery_admin:
            env["STALWART_RECOVERY_ADMIN"] = recovery_admin
        log = open(self.dir / "logs" / "stdout.log", "ab")
        proc = subprocess.Popen([str(self.bin), "--config", str(self.dir / "etc" / "config.json")],
                                env=env, stdout=log, stderr=log, start_new_session=True)
        self.pidfile.write_text(str(proc.pid))

    def stop_stalwart(self):
        if not self.pidfile.exists():
            return
        try:
            pid = int(self.pidfile.read_text())
            os.kill(pid, signal.SIGTERM)
            for _ in range(100):
                # Reap it if it is our child, so the liveness probe below is accurate.
                try:
                    os.waitpid(pid, os.WNOHANG)
                except ChildProcessError:
                    pass
                os.kill(pid, 0)
                time.sleep(0.1)
            os.kill(pid, signal.SIGKILL)
        except (ProcessLookupError, ValueError):
            pass
        self.pidfile.unlink(missing_ok=True)

    def up(self):
        self.start_stalwart()

    def down(self):
        self.stop_stalwart()

    def bootstrap_overrides(self):
        return {
            "requestTlsCertificate": False,
            "dataStore": {"@type": "RocksDb", "path": str(self.dir / "data")},
            "tracer": {"@type": "Log", "enable": True, "level": "info", "ansi": False,
                       "path": str(self.dir / "logs"), "prefix": "stalwart.log", "rotate": "daily"},
        }

    def listeners(self):
        return {
            "smtp": _listener("smtp", "smtp", self.SMTP_PORT, tls=False),
            "submission": _listener("submission", "smtp", self.SUBMISSION_PORT, tls=False),
            "imap": _listener("imap", "imap", self.IMAP_PORT, tls=False),
            "http": _listener("http", "http", self.HTTP_PORT, tls=False),
        }

    def settings_overrides(self):
        return [
            {"@type": "update", "object": "Imap", "value": {"allowPlainTextAuth": True}},
            {"@type": "update", "object": "MtaStageAuth", "value": {"saslMechanisms": {
                "match": {"0": {"if": f"local_port != {self.SMTP_PORT}", "then": "[plain, login, oauthbearer, xoauth2]"}},
                "else": "false"}}},
        ]


    # Stalwart's defaults tell server-to-server mail from client submission by
    # `local_port == 25`: sender checks (SPF, DKIM, DMARC, reverse DNS), accepting
    # mail without a login, and the trace headers all hang off it.
    PORT_25_OBJECTS = ("MtaStageAuth", "MtaStageData", "MtaStageEhlo", "SenderAuth")

    def adapt_defaults(self, server) -> None:
        """Point those defaults at this runtime's SMTP port, so it filters mail as port 25 does."""
        port_25 = re.compile(r"local_port (==|!=) 25\b")
        for obj in self.PORT_25_OBJECTS:
            patch = {}
            for field, value in server.get_singleton(obj).items():
                text = json.dumps(value)
                moved = port_25.sub(rf"local_port \1 {self.SMTP_PORT}", text)
                if moved != text:
                    patch[field] = json.loads(moved)
            if patch:
                server.update(obj, "singleton", patch)


def get_runtime(cfg: Config) -> Runtime:
    kind = cfg["HMAIL_RUNTIME"]
    if kind == "docker":
        return DockerRuntime(cfg)
    if kind == "native":
        return NativeRuntime(cfg)
    raise RuntimeError_(f"unknown HMAIL_RUNTIME {kind!r} (expected docker or native)")
