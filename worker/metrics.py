"""Just enough of the Prometheus text format, and an HTTP endpoint to serve it.

Standard library only, like the rest of the worker. A metric is a name, a help
line, a type and samples; ``render`` turns a list of them into the text that
Prometheus scrapes.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"


@dataclass
class Metric:
    name: str
    help: str
    type: str = "gauge"
    samples: list[tuple[dict, float]] = field(default_factory=list)

    def set(self, value: float, **labels: str) -> "Metric":
        """Set the sample with these labels, replacing an earlier value."""
        self.samples = [(l, v) for l, v in self.samples if l != labels] + [(labels, value)]
        return self

    def inc(self, amount: float = 1, **labels: str) -> None:
        current = next((v for l, v in self.samples if l == labels), 0)
        self.set(current + amount, **labels)


def _escape(value: str) -> str:
    return str(value).replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _number(value: float) -> str:
    return str(int(value)) if float(value).is_integer() else repr(float(value))


def render(metrics: list[Metric]) -> str:
    lines = []
    for m in metrics:
        if not m.samples:
            continue
        lines += [f"# HELP {m.name} {m.help}", f"# TYPE {m.name} {m.type}"]
        for labels, value in m.samples:
            inner = ",".join(f'{k}="{_escape(v)}"' for k, v in labels.items())
            lines.append(f"{m.name}{{{inner}}} {_number(value)}" if inner else f"{m.name} {_number(value)}")
    return "\n".join(lines) + "\n" if lines else ""


def serve(port: int, collect, *, host: str = "0.0.0.0") -> ThreadingHTTPServer:
    """Serve ``collect()`` (the text to return) at /metrics, on a background thread."""

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path.split("?")[0] != "/metrics":
                self.send_error(404)
                return
            try:
                body = collect().encode()
            except Exception as e:  # a scrape must never take the process down
                self.send_error(500, str(e)[:200])
                return
            self.send_response(200)
            self.send_header("Content-Type", CONTENT_TYPE)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer((host, port), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server
