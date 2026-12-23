"""Running behind a reverse proxy that already owns ports 80 and 443.

By default h-mail starts its own Caddy. On a server whose HTTPS ports belong to
an existing `caddy-docker-proxy <https://github.com/lucaslorentz/caddy-docker-proxy>`_
(a Caddy that builds its routes from container labels), `hmail init
--edge-network <network>` instead writes ``compose.edge.yaml``: the same
services without h-mail's Caddy, attached to that proxy's Docker network and
labelled so it routes h-mail's hostnames and obtains their certificates.

With a front door whose own Caddy serves HTTPS (`hmail front setup --web
caddy`), the certificates live there instead. The labels then describe plain
HTTP sites that answer only the front door's end of the tunnel.
"""

from __future__ import annotations

from .config import ROOT, Config

COMPOSE_NAME = "compose.edge.yaml"


def enabled(cfg: Config) -> bool:
    return bool(cfg.get("HMAIL_EDGE_NETWORK"))


def _labels(pairs: list[tuple[str, str]]) -> str:
    return "".join(f'      {key}: "{value}"\n' for key, value in pairs)


def _behind_front(cfg: Config) -> str | None:
    """The front door's tunnel address when its Caddy serves HTTPS for us, else None."""
    if cfg.get("HMAIL_FRONT_WEB") != "caddy" or not cfg.get("HMAIL_FRONT_NET"):
        return None
    from .front import addresses
    return addresses(cfg["HMAIL_FRONT_NET"])[0]


def compose_text(cfg: Config) -> str:
    """The Compose file for a shared-edge deployment.

    Hostnames stay as ``${...}`` references to ``.env`` so `hmail domain add`
    only has to recreate the labelled container. (Behind a front door's Caddy
    the extra hostnames are written out, each needing its ``http://`` prefix;
    the file is then rewritten when the domains change.)
    """
    network, proxy = cfg["HMAIL_EDGE_NETWORK"], cfg["HMAIL_EDGE_CONTAINER"]
    snippet = cfg.get("HMAIL_EDGE_IMPORT") or ""
    imports = lambda site: [(f"{site}.import", snippet)] if snippet else []  # noqa: E731
    front_door = _behind_front(cfg)
    if front_door:
        # Anyone else reaching these names on this proxy is sent to HTTPS, which
        # by DNS is the front door; nothing is served to them in the clear.
        guard = lambda site: [(f"{site}.@direct", f"not remote_ip {front_door}"),  # noqa: E731
                              (f"{site}.redir", "@direct https://{host}{uri} permanent")]
        # Two proxies are in front now. Pass on the visitor's address alone, not
        # the chain ending in the front door: Stalwart acts on the last entry,
        # and would ban the front door for what one visitor did.
        visitor = lambda site: [(f"{site}.reverse_proxy.header_up", "X-Forwarded-For {client_ip}")]  # noqa: E731
        extra = [h.strip() for h in (cfg.get("HMAIL_EDGE_HOSTS") or "").split(",") if h.strip()]
        stalwart = _labels([
            # JMAP, CalDAV/CardDAV, admin UI, ACME challenges for the mail ports'
            # certificate, and each domain's autoconfig and MTA-STS names.
            ("caddy_0", ", ".join(["http://${HMAIL_MAIL_HOST}"] + [f"http://{h}" for h in extra])),
            *imports("caddy_0"),
            *guard("caddy_0"),
            ("caddy_0.reverse_proxy", "{{upstreams 8080}}"),
            *visitor("caddy_0"),
        ])
        webmail = _labels([
            ("caddy", "http://${HMAIL_WEB_HOST}"),
            *imports("caddy"),
            *guard("caddy"),
            ("caddy.encode", "zstd gzip"),
            ("caddy.reverse_proxy", "{{upstreams 3000}}"),
            *visitor("caddy"),
        ])
        how = (f"serves h-mail's names as plain HTTP, to the front door ({front_door}) only;\n"
               "# the front door's own Caddy holds the certificates. It is")
        links = ("    # The webmail server reaches the mail server directly (JMAP_INTERNAL_SERVER_URL\n"
                 "    # in compose.yaml); the public JMAP URL is the front door's.\n")
        return _document(network, proxy, how, stalwart, webmail, links)
    stalwart = _labels([
        # JMAP, CalDAV/CardDAV, admin UI, and each domain's autoconfig and MTA-STS names.
        ("caddy_0", "${HMAIL_MAIL_HOST}, ${HMAIL_EDGE_HOSTS}"),
        *imports("caddy_0"),
        ("caddy_0.reverse_proxy", "{{upstreams 8080}}"),
        # Plain HTTP on the mail hostname: ACME challenges for the certificate
        # Stalwart obtains for the mail ports; everything else goes to HTTPS.
        ("caddy_1", "http://${HMAIL_MAIL_HOST}"),
        ("caddy_1.handle_0", "/.well-known/acme-challenge/*"),
        ("caddy_1.handle_0.reverse_proxy", "{{upstreams 8080}}"),
        ("caddy_1.handle_1.redir", "https://{host}{uri} permanent"),
    ])
    webmail = _labels([
        ("caddy", "${HMAIL_WEB_HOST}"),
        *imports("caddy"),
        ("caddy.encode", "zstd gzip"),
        ("caddy.reverse_proxy", "{{upstreams 3000}}"),
    ])
    links = ("    # The webmail server verifies sessions against the public JMAP URL. This\n"
             "    # name keeps that request on the Docker network (no NAT hairpin).\n"
             "    external_links:\n"
             f'      - "{proxy}:${{HMAIL_MAIL_HOST}}"\n')
    return _document(network, proxy, "serves HTTPS,", stalwart, webmail, links)


def _document(network: str, proxy: str, how: str, stalwart: str, webmail: str, links: str) -> str:
    return f"""\
# Written by `hmail init --edge-network {network}`; `.env` selects it through
# COMPOSE_FILE. The services of compose.yaml without h-mail's own Caddy: the
# existing proxy `{proxy}` on the Docker network `{network}` {how}
# configured by the caddy-docker-proxy labels below.
#
# Every container on `{network}` can reach Stalwart's HTTP port directly.

name: hmail

services:
  stalwart:
    extends:
      file: compose.yaml
      service: stalwart
    networks: [hmail, edge]
    labels:
{stalwart}
  webmail:
    extends:
      file: compose.yaml
      service: webmail
    networks: [hmail, edge]
{links}    labels:
{webmail}
  worker:
    extends:
      file: compose.yaml
      service: worker

volumes:
  stalwart-etc:
  stalwart-data:
  webmail-data:

networks:
  hmail:
  edge:
    name: {network}
    external: true
"""


def write(cfg: Config) -> None:
    (ROOT / COMPOSE_NAME).write_text(compose_text(cfg))
