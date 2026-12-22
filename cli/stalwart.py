"""Minimal client for Stalwart's JMAP endpoint (management objects and mail).

Stdlib only. Management objects are addressed as ``x:<Type>/get|set|query``
under the ``urn:stalwart:jmap`` capability; this is the same interface the
Stalwart WebUI and stalwart-cli use.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

CORE = "urn:ietf:params:jmap:core"
MGMT = "urn:stalwart:jmap"
MAIL = "urn:ietf:params:jmap:mail"
SUBMISSION = "urn:ietf:params:jmap:submission"


class StalwartError(RuntimeError):
    pass


_own_addresses: dict[tuple[str, int], str] = {}


def forwarded_for(url: str) -> dict[str, str]:
    """An ``X-Forwarded-For`` header giving this machine's own address towards `url`.

    The mail server's HTTP listener sits behind one proxy and takes each
    client's address from that header. h-mail's own programs (this CLI, the
    worker, the exporter) call the listener directly, and every request
    without the header is logged as a warning. Sending the address the mail
    server sees the connection come from anyway keeps its log quiet and
    changes nothing else.

    Empty if that address cannot be found, and for a loopback address: the
    mail server answers 400 to a loopback address in the header, and does not
    warn about connections that really come from one.
    """
    parts = urllib.parse.urlsplit(url)
    if not parts.hostname:
        return {}
    key = (parts.hostname, parts.port or (443 if parts.scheme == "https" else 80))
    if key not in _own_addresses:
        try:
            family, _, _, _, peer = socket.getaddrinfo(*key, type=socket.SOCK_DGRAM)[0]
            # Connecting a UDP socket sends nothing; it only picks the route,
            # and with it the address this machine would use.
            with socket.socket(family, socket.SOCK_DGRAM) as s:
                s.connect(peer)
                _own_addresses[key] = s.getsockname()[0]
        except OSError:
            return {}       # not remembered: the name may resolve once the server is up
    address = _own_addresses[key].split("%")[0]     # without an IPv6 zone
    return {} if ipaddress.ip_address(address).is_loopback else {"X-Forwarded-For": address}


class Stalwart:
    def __init__(self, url: str, user: str, password: str, *, verify_tls: bool = True, timeout: float = 30):
        self.url = url.rstrip("/")
        self.timeout = timeout
        token = base64.b64encode(f"{user}:{password}".encode()).decode()
        self._headers = {"Authorization": f"Basic {token}", "Content-Type": "application/json"}
        self._ctx = None
        if self.url.startswith("https") and not verify_tls:
            self._ctx = ssl.create_default_context()
            self._ctx.check_hostname = False
            self._ctx.verify_mode = ssl.CERT_NONE
        self._session = None

    # -- transport ---------------------------------------------------------

    def _request(self, path: str, body: bytes | None = None, headers: dict | None = None):
        req = urllib.request.Request(self.url + path, data=body,
                                     headers={**self._headers, **forwarded_for(self.url), **(headers or {})})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout, context=self._ctx) as resp:
                return resp.read()
        except urllib.error.HTTPError as e:
            detail = e.read().decode(errors="replace")[:500]
            raise StalwartError(f"HTTP {e.code} for {path}: {detail}") from None
        except (urllib.error.URLError, OSError) as e:
            raise StalwartError(f"cannot reach {self.url}{path}: {e}") from None

    def session(self) -> dict:
        if self._session is None:
            self._session = json.loads(self._request("/jmap/session"))
        return self._session

    def wait_ready(self, seconds: float = 60) -> None:
        """Block until the JMAP session endpoint answers with our credentials."""
        deadline = time.monotonic() + seconds
        last = None
        while time.monotonic() < deadline:
            try:
                self._session = None
                self.session()
                return
            except StalwartError as e:
                last = e
                time.sleep(1)
        raise StalwartError(f"Stalwart did not become ready within {seconds:.0f}s: {last}")

    def call(self, method_calls: list, using: list[str] | None = None) -> list:
        """Send raw JMAP method calls and return the method responses."""
        body = json.dumps({"using": using or [CORE, MGMT], "methodCalls": method_calls}).encode()
        data = json.loads(self._request("/jmap", body))
        return data["methodResponses"]

    def call1(self, method: str, args: dict, using: list[str] | None = None) -> dict:
        """Single method call; raises on a JMAP method-level error."""
        name, result, _ = self.call([[method, args, "0"]], using)[0]
        if name == "error":
            raise StalwartError(f"{method}: {result.get('type')}: {result.get('description', '')}")
        return result

    # -- management objects --------------------------------------------------

    def get(self, obj: str, ids: list[str] | None = None) -> list[dict]:
        return self.call1(f"x:{obj}/get", {"ids": ids})["list"]

    def get_singleton(self, obj: str) -> dict:
        return self.get(obj, ["singleton"])[0]

    def create(self, obj: str, items: dict[str, dict]) -> dict[str, dict]:
        """Create objects keyed by a client reference; returns ref -> created."""
        res = self.call1(f"x:{obj}/set", {"create": items})
        _raise_set_errors(obj, res, "notCreated")
        return res.get("created") or {}

    def update(self, obj: str, obj_id: str, patch: dict) -> dict:
        res = self.call1(f"x:{obj}/set", {"update": {obj_id: patch}})
        _raise_set_errors(obj, res, "notUpdated")
        return (res.get("updated") or {}).get(obj_id) or {}

    def destroy(self, obj: str, ids: list[str]) -> None:
        res = self.call1(f"x:{obj}/set", {"destroy": ids})
        _raise_set_errors(obj, res, "notDestroyed")

    def reload_settings(self) -> None:
        """Make the running server pick up changed settings (most are read at start)."""
        self.create("Action", {"reload": {"@type": "ReloadSettings"}})

    def apply(self, plan: list[dict]) -> list:
        """Apply a plan in stalwart-cli's NDJSON shape.

        Each op is ``{"@type": "create"|"update", "object": <Type>, "value": ...}``.
        ``create`` values are keyed by client reference; ``update`` values are the
        patch for a singleton, or ``{id: patch}`` when ``"id"`` is absent and the
        object is not a singleton (pass ``"id"`` explicitly to be unambiguous).
        """
        out = []
        for op in plan:
            kind, obj, value = op["@type"], op["object"], op["value"]
            if kind == "create":
                out.append(self.create(obj, value))
            elif kind == "update":
                out.append(self.update(obj, op.get("id", "singleton"), value))
            else:
                raise StalwartError(f"unsupported plan op {kind!r}")
        return out


def _raise_set_errors(obj: str, res: dict, key: str) -> None:
    failed = res.get(key)
    if failed:
        parts = [f"{ref}: {err.get('type')}: {err.get('description', '')} {err.get('properties', '')}".strip()
                 for ref, err in failed.items()]
        raise StalwartError(f"{obj} {key}: " + "; ".join(parts))
