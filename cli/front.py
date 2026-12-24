"""A static front door on a remote server (a small VPS).

For a mail server on a connection without a usable public address: dynamic,
no reverse DNS, or port 25 blocked. The VPS lends its address and nothing
else. A point-to-point WireGuard tunnel links the two machines:

* in: HAProxy on the VPS passes the mail ports (and 80/443) down the tunnel,
  announcing each client's real address with the PROXY protocol, so sender
  checks and the spam filter keep working;
* out: this server routes everything it sends to port 25 into the tunnel, and
  the VPS sends it on from its own address.

No mail software runs on the VPS and no mail is stored there. TLS still ends
on this server, so the VPS sees what any network hop sees.

A VPS whose ports 80 and 443 already belong to a Caddy of its own can still be
used (``--web caddy``): HAProxy then passes the mail ports only, and that Caddy
serves h-mail's hostnames, forwarding the requests down the tunnel as plain
HTTP. In that mode HTTPS, unlike mail, is decrypted on the VPS.

`hmail front setup` writes two files into ``front/``: the WireGuard
configuration for this server and a setup script to run on the VPS.
"""

from __future__ import annotations

import base64
import ipaddress
import secrets
from pathlib import Path

from .config import ROOT, Config
from .stalwart import Stalwart, StalwartError

INTERFACE = "hmailfront"        # WireGuard interface name on both machines
TABLE = 2525                    # routing table and rule priority on this server
MTU = 1420                      # WireGuard over a 1500-byte internet path
MAIL_PORTS = (25, 465, 587, 993)
METRICS_PORT = 8405             # HAProxy's metrics, on the VPS's tunnel address only
WEB_PORTS = (80, 443)
DIR = ROOT / "front"
HOME_CONF, VPS_SCRIPT = f"{INTERFACE}.conf", "hmail-front-setup.sh"
# systemd-networkd deletes routing rules and routes it did not create whenever
# it starts (a package upgrade restarts it), and with them the rule that sends
# port 25 into the tunnel: mail then leaves from this machine's own address.
# This drop-in tells it to leave them alone.
NETWORKD_DROPIN = "/etc/systemd/networkd.conf.d/hmail-front.conf"
NETWORKD_CONF = ("# h-mail front door: keep the port-25 routing rule and routes that "
                 f"wg-quick@{INTERFACE} adds.\n"
                 "[Network]\nManageForeignRoutingPolicyRules=no\nManageForeignRoutes=no\n")
EXEMPT_REASON = "h-mail front door"
WEB_TUNNEL, WEB_CADDY = "tunnel", "caddy"    # how ports 80/443 on the VPS are handled
# Destinations that must never be pulled into the tunnel by the port-25 rule.
PRIVATE_NETS = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16")
# Listeners that sit behind the front. The HTTP listener is not one of them:
# it is reached through the HTTPS proxy, never directly.
PROXIED_PROTOCOLS = ("smtp", "imap")

_P = 2**255 - 19


def x25519(scalar: bytes, point: bytes = (9).to_bytes(32, "little")) -> bytes:
    """Curve25519 scalar multiplication (RFC 7748); with the default point, the public key.

    Only used to derive public keys while writing configuration files, so it
    does not need to run in constant time.
    """
    k = bytearray(scalar)
    k[0] &= 248
    k[31] = (k[31] & 127) | 64
    n = int.from_bytes(k, "little")
    x1 = int.from_bytes(point, "little") & ((1 << 255) - 1)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for t in reversed(range(255)):
        bit = (n >> t) & 1
        if swap ^ bit:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = bit
        a, b = (x2 + z2) % _P, (x2 - z2) % _P
        aa, bb = a * a % _P, b * b % _P
        e = (aa - bb) % _P
        da, cb = (x3 - z3) * a % _P, (x3 + z3) * b % _P
        x3, z3 = (da + cb) ** 2 % _P, x1 * (da - cb) ** 2 % _P
        x2, z2 = aa * bb % _P, e * (aa + 121665 * e) % _P
    if swap:
        x2, z2 = x3, z3
    return (x2 * pow(z2, _P - 2, _P) % _P).to_bytes(32, "little")


def new_keypair() -> tuple[str, str]:
    """A WireGuard (private, public) key pair, base64 as `wg` prints them."""
    private = secrets.token_bytes(32)
    return base64.b64encode(private).decode(), base64.b64encode(x25519(private)).decode()


def addresses(tunnel_net: str) -> tuple[str, str, int]:
    """(VPS address, this server's address, prefix length) inside the tunnel."""
    try:
        net = ipaddress.ip_network(tunnel_net)
    except ValueError:
        net = None
    if net is None or net.version != 4 or not net.is_private or not 16 <= net.prefixlen <= 30:
        raise StalwartError(f"{tunnel_net} is not a private IPv4 network (/16 to /30) with room for two addresses")
    return str(net[1]), str(net[2]), net.prefixlen


def home_conf(*, private_key: str, peer_public: str, preshared: str, tunnel_net: str,
              endpoint: str, port: int) -> str:
    """wg-quick configuration for this server."""
    vps, home, prefix = addresses(tunnel_net)
    throws = "".join(f"PostUp = ip route replace throw {net} table {TABLE}\n" for net in PRIVATE_NETS)
    clamp = "FORWARD -o %i -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu"
    return f"""\
# h-mail front door, this server's end. Written by `hmail front setup`.
# Install as /etc/wireguard/{INTERFACE}.conf; start with
#   systemctl enable --now wg-quick@{INTERFACE}
#
# Only connections to port 25 on public addresses are sent into the tunnel
# (table {TABLE}); everything else this machine does keeps its normal route.

[Interface]
PrivateKey = {private_key}
Address = {home}/{prefix}
# Fixed, not derived from the local network card: the path crosses the internet.
MTU = {MTU}
Table = off
# Replies to tunnelled mail arrive here from public addresses.
PostUp = sysctl -qw net.ipv4.conf.%i.rp_filter=2
PostUp = ip route replace default dev %i table {TABLE}
{throws}PostUp = ip rule add priority {TABLE} ipproto 6 dport 25 lookup {TABLE}
# The mail server runs in a container; give its packets this end's address.
PostUp = iptables -t nat -A POSTROUTING -o %i -j MASQUERADE
PostUp = iptables -t mangle -A {clamp}
PostDown = ip rule del priority {TABLE}
PostDown = ip route flush table {TABLE}
PostDown = iptables -t nat -D POSTROUTING -o %i -j MASQUERADE
PostDown = iptables -t mangle -D {clamp}

[Peer]
PublicKey = {peer_public}
PresharedKey = {preshared}
Endpoint = {endpoint}:{port}
AllowedIPs = 0.0.0.0/0
# This end is behind NAT and must keep the path open for incoming mail.
PersistentKeepalive = 25
"""


def vps_conf(*, private_key: str, peer_public: str, preshared: str, tunnel_net: str, port: int) -> str:
    """wg-quick configuration for the VPS. ``@LOCAL_IP@`` is filled in by the setup script."""
    vps, home, prefix = addresses(tunnel_net)
    rules = [
        # Inserted at the top one by one, so the last line here ends up first.
        f"FORWARD -i %i -j DROP",
        f"FORWARD -i %i -s {home} -p tcp --dport 25 -j ACCEPT",
        f"FORWARD -o %i -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
    ]
    nat = f"POSTROUTING -s {home}/32 ! -o %i -j SNAT --to-source @LOCAL_IP@"
    clamp = "FORWARD -i %i -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu"
    up = "".join(f"PostUp = iptables -I {r.replace('FORWARD', 'FORWARD 1', 1)}\n" for r in rules)
    down = "".join(f"PostDown = iptables -D {r}\n" for r in rules)
    return f"""\
# h-mail front door, VPS end. Written by {VPS_SCRIPT}.
# The mail server may use this machine for one thing only: connections to
# port 25, which leave from this machine's public address.

[Interface]
PrivateKey = {private_key}
Address = {vps}/{prefix}
MTU = {MTU}
ListenPort = {port}
PostUp = sysctl -qw net.ipv4.ip_forward=1
{up}PostUp = iptables -t nat -A {nat}
PostUp = iptables -t mangle -A {clamp}
{down}PostDown = iptables -t nat -D {nat}
PostDown = iptables -t mangle -D {clamp}

[Peer]
PublicKey = {peer_public}
PresharedKey = {preshared}
AllowedIPs = {home}/32
"""


def haproxy_metrics(vps: str) -> str:
    """HAProxy section serving its own metrics to the mail server's end of the tunnel.

    Only the tunnel address is listened on, and WireGuard admits one peer."""
    return f"""# Connection counts and health for monitoring (`hmail monitoring`), readable
# from the mail server through the tunnel and from nowhere else.
frontend metrics
    mode http
    bind {vps}:{METRICS_PORT}
    timeout client 15s
    http-request use-service prometheus-exporter if {{ path /metrics }}
    http-request deny
"""


def haproxy_cfg(bind: str, home: str, *, web_proxy: bool, ports: dict[int, int] | None = None,
                web: bool = True, bind6: str | None = None, metrics: str | None = None) -> str:
    """HAProxy configuration for the VPS: plain TCP forwarding, nothing decrypted.

    `ports` maps a port on the VPS to a port on this server (default: the same
    numbers). Mail ports always carry the PROXY header; 80/443 only if the HTTPS
    proxy on this server has been told to expect it (`web_proxy`). Without
    `web`, 80/443 are left out: something else on the VPS serves them.

    With `bind6` the same ports are also accepted on that IPv6 address. The
    tunnel itself stays IPv4; the PROXY header carries the IPv6 client address.

    `metrics` is the VPS's tunnel address, on which HAProxy then serves its
    metrics (see `haproxy_metrics`).
    """
    ports = ports or {p: p for p in MAIL_PORTS + (WEB_PORTS if web else ())}
    blocks = []
    for listen, target in ports.items():
        proxied = listen not in WEB_PORTS or web_proxy
        blocks.append(f"listen port{listen}\n"
                      f"    bind {bind}:{listen}\n"
                      + (f"    bind [{bind6}]:{listen}\n" if bind6 else "") +
                      f"    server home {home}:{target}{' send-proxy-v2' if proxied else ''}\n")
    return f"""\
# h-mail front door: pass these ports to the mail server through the tunnel.
global
    maxconn 4000
    user haproxy
    group haproxy

defaults
    mode tcp
    timeout connect 10s
    # Long enough for an idle IMAP connection (clients wait up to 29 minutes).
    timeout client 35m
    timeout server 35m
    option clitcpka
    option srvtcpka

""" + "\n".join(blocks + ([haproxy_metrics(metrics)] if metrics else []))


def caddy_snippet(hosts: list[str], home: str) -> str:
    """Sites for the VPS's own Caddy (`--web caddy`): h-mail's hostnames, sent down the tunnel."""
    return f"""\
# h-mail front door: these names are served by the mail server at the other
# end of the WireGuard tunnel. Written by {VPS_SCRIPT}; when a mail domain is
# added or removed there, edit the list of names and reload Caddy.
{", ".join(hosts)} {{
	reverse_proxy {home}:80
}}
"""


def vps_script(*, public_ip: str, tunnel_net: str, port: int, web_proxy: bool, wg_conf: str,
               web: str = WEB_TUNNEL, hosts: list[str] | None = None, public_ip6: str | None = None) -> str:
    """The self-contained setup script for the VPS. It embeds the VPS's private key."""
    vps, home, _ = addresses(tunnel_net)
    own_caddy = web == WEB_CADDY
    ports = MAIL_PORTS + (() if own_caddy else WEB_PORTS)
    haproxy = haproxy_cfg("@LOCAL_IP@", home, web_proxy=web_proxy, web=not own_caddy, bind6=public_ip6,
                          metrics=vps)
    tcp_ports = ",".join(str(p) for p in ports)
    port_list = " ".join(str(p) for p in ports)
    snippet = caddy_snippet(hosts or [], home) if own_caddy else ""
    web_note = ("\n# Ports 80 and 443 stay with the Caddy already running here, which is given\n"
                "# h-mail's hostnames to serve and forwards them through the tunnel.\n#" if own_caddy else "")
    return f"""\
#!/usr/bin/env bash
# h-mail front door: setup for the remote server (VPS).
#
# Written by `hmail front setup`. Run it as root on a Debian or Ubuntu server
# whose public address is {public_ip}:
#
#     bash {VPS_SCRIPT}            # install or update
#     bash {VPS_SCRIPT} --remove   # undo
#
# It sets up a WireGuard tunnel to the mail server and HAProxy to pass ports
# {tcp_ports} through it. No mail software is installed and no mail is stored
# here.
#{web_note}
# THIS FILE CONTAINS A PRIVATE KEY. Delete it from the VPS once it has run.
set -euo pipefail

IFACE={INTERFACE}
PUBLIC_IP={public_ip}
PUBLIC_IP6={public_ip6 or ""}
WG_PORT={port}
PORTS="{port_list}"
WG_CONF=/etc/wireguard/$IFACE.conf
HAPROXY_CFG=/etc/haproxy/hmail-front.cfg
UNIT=/etc/systemd/system/hmail-front-proxy.service
SYSCTL=/etc/sysctl.d/90-hmail-front.conf
OWN_CADDY={"yes" if own_caddy else "no"}
CADDYFILE=/etc/caddy/Caddyfile
CADDY_SITES=/etc/caddy/hmail-front.caddy

die() {{ echo "error: $*" >&2; exit 1; }}

[ "$(id -u)" = 0 ] || die "run this script as root"
command -v apt-get >/dev/null || die "this script supports Debian and Ubuntu only"
command -v systemctl >/dev/null || die "systemd is required"

if [ "${{1:-}}" = "--remove" ]; then
    systemctl disable --now hmail-front-proxy.service 2>/dev/null || true
    systemctl disable --now "wg-quick@$IFACE" 2>/dev/null || true
    rm -f "$UNIT" "$HAPROXY_CFG" "$WG_CONF" "$SYSCTL"
    systemctl daemon-reload
    if [ "$OWN_CADDY" = yes ] && grep -qxF "import $CADDY_SITES" "$CADDYFILE" 2>/dev/null; then
        sed -i "\\|^import $CADDY_SITES\\$|d" "$CADDYFILE"
        rm -f "$CADDY_SITES"
        systemctl reload caddy
    fi
    echo "Removed. The wireguard-tools and haproxy packages were left installed."
    exit 0
fi
[ $# = 0 ] || die "unknown argument: $1"
if [ "$OWN_CADDY" = yes ]; then
    command -v caddy >/dev/null && [ -f "$CADDYFILE" ] \\
        || die "expected a Caddy on this machine configured by $CADDYFILE"
fi

echo "==> Installing WireGuard and HAProxy"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q wireguard-tools haproxy iptables iproute2

# The address to listen on and to send from. Usually the public address itself;
# on providers that map it onto a private one (1:1 NAT), that private address.
if ip -4 -o addr show | grep -qw "inet $PUBLIC_IP"; then
    LOCAL_IP=$PUBLIC_IP
else
    LOCAL_IP=$(ip -4 route get 1.1.1.1 | sed -n 's/.* src \\([0-9.]*\\).*/\\1/p')
    [ -n "$LOCAL_IP" ] || die "cannot find this machine's outgoing IPv4 address"
    echo "note: $PUBLIC_IP is not configured on this machine; using $LOCAL_IP,"
    echo "      which your provider must map to $PUBLIC_IP."
fi

if [ -n "$PUBLIC_IP6" ]; then
    ip -6 -o addr show scope global | grep -qw "inet6 $PUBLIC_IP6" \\
        || die "the IPv6 address $PUBLIC_IP6 is not configured on this machine"
fi

# Stop our own proxy first so an update does not trip over itself.
systemctl stop hmail-front-proxy.service 2>/dev/null || true
for port in $PORTS; do
    busy=$(ss -Hltnp "sport = :$port" | awk -v ip="$LOCAL_IP" \\
        '$4 ~ "^(0\\\\.0\\\\.0\\\\.0|\\\\*|\\\\[::\\\\]|" ip "):" {{print $NF}}' | head -n1)
    [ -z "$busy" ] || die "port $port is already in use on this machine ($busy); free it first"
    if [ -n "$PUBLIC_IP6" ] && ss -Hltn "sport = :$port" | grep -qF "[$PUBLIC_IP6]:$port"; then
        die "port $port is already in use on $PUBLIC_IP6; free it first"
    fi
done

echo "==> Writing configuration"
umask 077
mkdir -p /etc/wireguard
sed "s/@LOCAL_IP@/$LOCAL_IP/g" > "$WG_CONF" <<'HMAIL_EOF'
{wg_conf}HMAIL_EOF

umask 022
sed "s/@LOCAL_IP@/$LOCAL_IP/g" > "$HAPROXY_CFG" <<'HMAIL_EOF'
{haproxy}HMAIL_EOF
haproxy -c -q -f "$HAPROXY_CFG" || die "HAProxy rejected $HAPROXY_CFG"

cat > "$UNIT" <<HMAIL_EOF
[Unit]
Description=h-mail front door (TCP forwarding to the mail server)
After=network-online.target wg-quick@$IFACE.service
Wants=network-online.target

[Service]
Type=notify
ExecStart=/usr/sbin/haproxy -Ws -f $HAPROXY_CFG
ExecReload=/bin/kill -USR2 \\$MAINPID
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
HMAIL_EOF

echo "net.ipv4.ip_forward = 1" > "$SYSCTL"
sysctl -q -p "$SYSCTL"

if [ "$OWN_CADDY" = yes ]; then
    echo "==> Adding h-mail's hostnames to Caddy"
    cat > "$CADDY_SITES" <<'HMAIL_EOF'
{snippet}HMAIL_EOF
    if ! grep -qxF "import $CADDY_SITES" "$CADDYFILE"; then
        cp -p "$CADDYFILE" "$CADDYFILE.before-hmail-front"
        printf '\\nimport %s\\n' "$CADDY_SITES" >> "$CADDYFILE"
    fi
    if ! caddy validate --adapter caddyfile --config "$CADDYFILE" >/dev/null 2>&1; then
        sed -i "\\|^import $CADDY_SITES\\$|d" "$CADDYFILE"
        die "Caddy rejected its configuration with $CADDY_SITES added; $CADDYFILE was put back"
    fi
    systemctl reload caddy
fi

if command -v ufw >/dev/null && ufw status | grep -q "^Status: active"; then
    echo "==> Opening ports in ufw"
    ufw allow "$WG_PORT/udp" >/dev/null
    ufw allow proto tcp to any port {tcp_ports} >/dev/null
    ufw allow in on "$IFACE" proto tcp to any port {METRICS_PORT} >/dev/null
fi

echo "==> Starting the tunnel and the proxy"
systemctl daemon-reload
systemctl enable -q "wg-quick@$IFACE" hmail-front-proxy.service
systemctl restart "wg-quick@$IFACE"
systemctl restart hmail-front-proxy.service

echo
echo "Done. This machine now forwards TCP ports {tcp_ports} on $LOCAL_IP"
echo "to the mail server and sends its outgoing mail from $PUBLIC_IP."
echo
if timeout 8 bash -c '</dev/tcp/gmail-smtp-in.l.google.com/25' 2>/dev/null; then
    echo "  [ ok ] outbound port 25 is open here"
else
    echo "  [FAIL] outbound port 25 looks blocked here; ask the provider to open it"
fi
echo
echo "Still to do:"
echo "  - at this provider, set the reverse DNS (PTR) of $PUBLIC_IP to the mail hostname"
echo "  - if the provider has its own firewall, allow UDP $WG_PORT and TCP {tcp_ports}"
echo "  - delete this script: it contains this machine's private key"
echo "  - on the mail server, start its end of the tunnel (see \\`hmail front\\`)"
"""


# -- state ------------------------------------------------------------------

def get(cfg: Config) -> dict | None:
    """The configured front door, from `.env`, or None."""
    if not cfg.get("HMAIL_FRONT_IP"):
        return None
    vps, home, _ = addresses(cfg["HMAIL_FRONT_NET"])
    return {"public_ip": cfg["HMAIL_FRONT_IP"], "endpoint": cfg["HMAIL_FRONT_ENDPOINT"],
            "tunnel_net": cfg["HMAIL_FRONT_NET"], "vps": vps, "home": home,
            "web": cfg.get("HMAIL_FRONT_WEB") or WEB_TUNNEL,
            "public_ip6": cfg.get("HMAIL_FRONT_IP6") or None,
            "web_proxy": cfg.get("HMAIL_FRONT_TRUST", "") == f"{vps}/32"}


def trust(server: Stalwart, network: str | None) -> list[str]:
    """Have the mail listeners expect the PROXY protocol from `network` (None: from nobody).

    Takes effect when Stalwart restarts. Returns the listeners changed.
    """
    changed = []
    for listener in server.get("NetworkListener"):
        if listener["protocol"] in PROXIED_PROTOCOLS:
            server.update("NetworkListener", listener["id"],
                          {"overrideProxyTrustedNetworks": {network: True} if network else {}})
            changed.append(listener["name"])
    return changed


def exempt(server: Stalwart, address: str | None) -> None:
    """Keep Stalwart's automatic bans off the front door's tunnel address (None: undo).

    Every connection comes from that address. Clients are judged by the address
    the front door announces for them; if one ever arrives without it, banning
    the front door itself would cut off everybody.
    """
    for entry in server.get("AllowedIp"):
        if entry.get("reason") == EXEMPT_REASON and entry.get("address") != address:
            server.destroy("AllowedIp", [entry["id"]])
    if address:
        if not any(e.get("address") == address for e in server.get("AllowedIp")):
            server.create("AllowedIp", {"front": {"address": address, "reason": EXEMPT_REASON}})
        stale = [e["id"] for e in server.get("BlockedIp") if e.get("address") == address]
        if stale:
            server.destroy("BlockedIp", stale)


def write_files(cfg: Config, *, public_ip: str, endpoint: str, port: int, tunnel_net: str,
                web_proxy: bool, directory: Path = DIR, web: str = WEB_TUNNEL,
                hosts: list[str] | None = None, public_ip6: str | None = None) -> tuple[Path, Path]:
    """Generate fresh keys and write both machines' files. Returns (home conf, VPS script)."""
    home_private, home_public = new_keypair()
    vps_private, vps_public = new_keypair()
    preshared = base64.b64encode(secrets.token_bytes(32)).decode()
    directory.mkdir(mode=0o700, exist_ok=True)
    directory.chmod(0o700)
    files = {
        HOME_CONF: home_conf(private_key=home_private, peer_public=vps_public, preshared=preshared,
                             tunnel_net=tunnel_net, endpoint=endpoint, port=port),
        VPS_SCRIPT: vps_script(public_ip=public_ip, tunnel_net=tunnel_net, port=port, web_proxy=web_proxy,
                               web=web, hosts=hosts, public_ip6=public_ip6,
                               wg_conf=vps_conf(private_key=vps_private, peer_public=home_public,
                                                preshared=preshared, tunnel_net=tunnel_net, port=port)),
    }
    for name, text in files.items():
        path = directory / name
        path.touch(mode=0o600)
        path.chmod(0o600)
        path.write_text(text)
    return directory / HOME_CONF, directory / VPS_SCRIPT


def networkd_command() -> str:
    """Shell command, for root, that installs NETWORKD_CONF. It takes effect when networkd next starts."""
    lines = NETWORKD_CONF.replace("\n", "\\n")
    return f"mkdir -p {NETWORKD_DROPIN.rsplit('/', 1)[0]} && printf '{lines}' > {NETWORKD_DROPIN}"


def describe(state: dict | None) -> str:
    if not state:
        return "Front door: none. This server sends and receives mail on its own address."
    if state["web"] == WEB_CADDY:
        web = ("  Ports 80 and 443 belong to the Caddy on the front door, which holds the certificates and\n"
               f"  forwards h-mail's hostnames to this server's proxy as HTTP from {state['vps']}.\n")
    else:
        seen = ("with each visitor's real address" if state["web_proxy"]
                else "which then sees every visitor as " + state["vps"])
        web = f"  Ports 80 and 443 are passed to this server's HTTPS proxy, {seen}.\n"
    return (f"Front door: {state['public_ip']} (tunnel to {state['endpoint']}, {state['tunnel_net']}).\n"
            f"  Mail ports {', '.join(map(str, MAIL_PORTS))} arrive through it with the sender's real address.\n"
            f"{web}"
            + (f"  Incoming connections are also accepted on {state['public_ip6']}; outgoing mail is IPv4 only.\n"
               if state["public_ip6"] else "") +
            f"  Outgoing connections to port 25 leave from {state['public_ip']}.")
