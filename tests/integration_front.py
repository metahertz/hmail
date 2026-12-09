#!/usr/bin/env python3
"""End-to-end check of the front door's network side, in network namespaces.

Builds a small "internet" on one machine and runs the files `hmail front setup`
generates (both WireGuard configurations and the HAProxy configuration) in it:

    hf-inet  203.0.113.10   a mail server out on the internet, and a client
    hf-vps   203.0.113.5    the front door (WireGuard + HAProxy)
    hf-home  203.0.113.50   the mail server's machine, "behind" its own address
    hf-ctr   172.30.0.2     a container on hf-home, as Stalwart is under Docker

    sudo python3 tests/integration_front.py

Needs root, Linux with WireGuard, and the commands ip, wg-quick, iptables and
haproxy. It does not run the VPS setup script itself (that needs apt and
systemd) or involve Docker. Everything it creates lives in the four namespaces
and is removed at the end.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

INET, VPS, HOME, CTR = "hf-inet", "hf-vps", "hf-home", "hf-ctr"
INET_IP, VPS_IP, HOME_IP = "203.0.113.10", "203.0.113.5", "203.0.113.50"
TUNNEL = "10.99.25.0/30"

# Answers every connection with the address it came from: "220 <peer>".
SINK = r"""
import socket, sys, threading
def serve(port):
    s = socket.create_server(("0.0.0.0", port))
    while True:
        c, peer = s.accept()
        c.sendall(f"220 {peer[0]}\r\n".encode()); c.close()
for p in sys.argv[1:]:
    threading.Thread(target=serve, args=(int(p),), daemon=True).start()
threading.Event().wait()
"""

# Stands in for the mail server: reports who connected and what the PROXY
# protocol header, if any, says about the real client: "220 via=<peer> client=<ip|none>".
BACKEND = r"""
import socket, sys, threading
SIG = b"\r\n\r\n\x00\r\nQUIT\n"
def handle(c, peer):
    c.settimeout(1.5)
    try:
        head = c.recv(28)
    except OSError:
        head = b""
    client = socket.inet_ntoa(head[16:20]) if head.startswith(SIG) and len(head) >= 20 else "none"
    c.sendall(f"220 via={peer[0]} client={client}\r\n".encode()); c.close()
def serve(port):
    s = socket.create_server(("0.0.0.0", port))
    while True:
        c, peer = s.accept()
        threading.Thread(target=handle, args=(c, peer), daemon=True).start()
for p in sys.argv[1:]:
    threading.Thread(target=serve, args=(int(p),), daemon=True).start()
threading.Event().wait()
"""

# Connects and prints the banner.
CLIENT = r"""
import socket, sys
host, port = sys.argv[1], int(sys.argv[2])
s = socket.socket(); s.settimeout(6)
try:
    s.connect((host, port)); print(s.recv(200).decode().strip())
except OSError as e:
    print("FAILED", e)
"""


def sh(cmd: str, ns: str | None = None, check: bool = True) -> str:
    argv = (["ip", "netns", "exec", ns] if ns else []) + cmd.split()
    res = subprocess.run(argv, capture_output=True, text=True)
    if check and res.returncode != 0:
        raise RuntimeError(f"`{cmd}`{' in ' + ns if ns else ''} failed: {res.stderr.strip() or res.stdout.strip()}")
    return res.stdout


def connect(ns: str, host: str, port: int) -> str:
    argv = ["ip", "netns", "exec", ns, sys.executable, "-c", CLIENT, host, str(port)]
    return subprocess.run(argv, capture_output=True, text=True, timeout=30).stdout.strip()


def main() -> int:
    if os.geteuid() != 0:
        print("run as root (sudo): this test creates network namespaces")
        return 2
    missing = [tool for tool in ("ip", "wg-quick", "iptables", "haproxy") if not shutil.which(tool)]
    if missing:
        print("missing commands:", ", ".join(missing))
        return 2

    from cli import front
    from cli.config import Config
    from tests.checks import Report

    report = Report()
    check = report.check
    work = Path(tempfile.mkdtemp(prefix="hmail-front-"))
    procs: list[subprocess.Popen] = []
    try:
        # -- the "internet": one segment, hf-inet is also everyone's default gateway
        for ns in (INET, VPS, HOME, CTR):
            sh(f"ip netns del {ns}", check=False)
            sh(f"ip netns add {ns}")
            sh("ip link set lo up", ns)
        sh("ip link add br0 type bridge", INET)
        sh(f"ip addr add {INET_IP}/24 dev br0", INET)
        sh("ip link set br0 up", INET)
        for ns, addr in ((VPS, VPS_IP), (HOME, HOME_IP)):
            sh(f"ip link add v-{ns[3:]} type veth peer name eth0 netns {ns}", INET)
            sh(f"ip link set v-{ns[3:]} master br0 up", INET)
            sh(f"ip addr add {addr}/24 dev eth0", ns)
            sh("ip link set eth0 up", ns)
            sh(f"ip route add default via {INET_IP}", ns)
        # -- a "container" behind the home machine, NATed as Docker does
        sh(f"ip link add c0 type veth peer name eth0 netns {CTR}", HOME)
        sh("ip addr add 172.30.0.1/24 dev c0", HOME)
        sh("ip link set c0 up", HOME)
        sh("ip addr add 172.30.0.2/24 dev eth0", CTR)
        sh("ip link set eth0 up", CTR)
        sh("ip route add default via 172.30.0.1", CTR)
        sh("sysctl -qw net.ipv4.ip_forward=1", HOME)
        sh("iptables -t nat -A POSTROUTING -s 172.30.0.0/24 ! -o c0 -j MASQUERADE", HOME)

        # -- the generated files
        home_conf, script = front.write_files(Config(), public_ip=VPS_IP, endpoint=VPS_IP, port=51820,
                                              tunnel_net=TUNNEL, web_proxy=False, directory=work / "front")
        vps_dir = work / "vps"
        vps_dir.mkdir()
        # The setup script carries the VPS's WireGuard configuration between its first pair of markers.
        embedded = script.read_text().split("<<'HMAIL_EOF'\n")[1].split("HMAIL_EOF\n")[0]
        vps_conf = vps_dir / home_conf.name
        vps_conf.write_text(embedded.replace("@LOCAL_IP@", VPS_IP))
        vps_conf.chmod(0o600)
        vps_tunnel, home_tunnel, _ = front.addresses(TUNNEL)
        haproxy = work / "haproxy.cfg"
        haproxy.write_text(front.haproxy_cfg(VPS_IP, home_tunnel, web_proxy=False))

        ports = [str(p) for p in front.MAIL_PORTS + front.WEB_PORTS]
        procs.append(subprocess.Popen(["ip", "netns", "exec", INET, sys.executable, "-c", SINK, "25", "8025"]))
        procs.append(subprocess.Popen(["ip", "netns", "exec", HOME, sys.executable, "-c", BACKEND, *ports]))

        sh(f"wg-quick up {vps_conf}", VPS)
        sh(f"wg-quick up {home_conf}", HOME)
        procs.append(subprocess.Popen(["ip", "netns", "exec", VPS, "haproxy", "-f", str(haproxy)]))
        time.sleep(2)

        ping = subprocess.run(["ip", "netns", "exec", HOME, "ping", "-c", "1", "-W", "5", vps_tunnel],
                              capture_output=True, text=True)
        check("the tunnel comes up between the two generated configurations", ping.returncode == 0,
              ping.stdout[-200:] + sh("wg show", HOME, check=False)[-300:])

        # -- inbound
        for port in front.MAIL_PORTS:
            got = connect(INET, VPS_IP, port)
            check(f"port {port} on the front door reaches the mail server with the client's real address",
                  got == f"220 via={vps_tunnel} client={INET_IP}", got)
        for port in front.WEB_PORTS:
            got = connect(INET, VPS_IP, port)
            check(f"port {port} is passed through without a PROXY header when not asked for one",
                  got == f"220 via={vps_tunnel} client=none", got)

        # -- outbound
        got = connect(HOME, INET_IP, 25)
        check("mail sent from the home machine leaves from the front door's address", got == f"220 {VPS_IP}", got)
        got = connect(CTR, INET_IP, 25)
        check("mail sent from a container on it does too", got == f"220 {VPS_IP}", got)
        got = connect(CTR, INET_IP, 8025)
        check("other traffic keeps its normal route", got == f"220 {HOME_IP}", got)
        # Push another port into the tunnel on purpose: the VPS must drop it.
        sh(f"ip rule add priority 100 ipproto 6 dport 8025 lookup {front.TABLE}", HOME)
        got = connect(HOME, INET_IP, 8025)
        sh("ip rule del priority 100", HOME)
        check("the front door refuses to carry anything but port 25 for the home machine",
              got.startswith("FAILED"), got)
        public = sh("ip route get 198.51.100.1 ipproto 6 dport 25", HOME)
        private = sh("ip route get 10.1.2.3 ipproto 6 dport 25", HOME)
        check("port 25 to a private address is not sent into the tunnel",
              f"dev {front.INTERFACE}" in public and f"dev {front.INTERFACE}" not in private,
              f"public: {public.strip()} | private: {private.strip()}")

        # -- taking it down
        sh(f"wg-quick down {home_conf}", HOME)
        rules = sh("ip rule", HOME)
        check("stopping the tunnel removes the port-25 rule", str(front.TABLE) not in rules, rules)
        sh(f"wg-quick down {vps_conf}", VPS)
        left = sh("iptables -S FORWARD", VPS) + sh("iptables -t nat -S POSTROUTING", VPS)
        check("stopping the front door removes its firewall rules",
              front.INTERFACE not in left and "SNAT" not in left, left)
    finally:
        for proc in procs:
            proc.terminate()
        for ns in (CTR, HOME, VPS, INET):
            sh(f"ip netns del {ns}", check=False)
        shutil.rmtree(work, ignore_errors=True)
    return report.finish()


if __name__ == "__main__":
    sys.exit(main())
