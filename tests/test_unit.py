"""Unit tests that need no running services: `python3 -m unittest discover tests`."""

import struct
import tempfile
import unittest
from pathlib import Path

from cli import dnsutil, doctor
from cli.config import Config, new_secret

ZONE = """\
example.org. IN MX 10 mx.example.org.
example.org. IN TXT "v=spf1 mx -all"
_dmarc.example.org. IN TXT "v=DMARC1; p=reject; rua=mailto:postmaster@example.org"
v1-rsa-20261127._domainkey.example.org. IN TXT (
    "v=DKIM1; k=rsa; p=AAAA"
    "BBBB"
)
mta-sts.example.org. IN CNAME mx.example.org.
_imaps._tcp.example.org. IN SRV 0 1 993 mx.example.org.
"""


class ZoneTests(unittest.TestCase):
    def setUp(self):
        self.records = doctor.parse_zone(ZONE)

    def test_parses_every_record(self):
        self.assertEqual([r.type for r in self.records], ["MX", "TXT", "TXT", "TXT", "CNAME", "SRV"])

    def test_multiline_txt_is_joined(self):
        dkim = next(r for r in self.records if "_domainkey" in r.name)
        self.assertEqual(dkim.value, "v=DKIM1; k=rsa; p=AAAABBBB")

    def test_check_dns_matches_and_classifies(self):
        live = {
            ("example.org", "MX"): ["10 MX.example.org."],           # case-insensitive match
            ("example.org", "TXT"): ["google-site-verification=x", "v=spf1 mx -all"],
            ("_dmarc.example.org", "TXT"): ["v=DMARC1; p=none"],      # wrong, required
            ("mta-sts.example.org", "CNAME"): [],                     # missing, optional
        }
        checks = doctor.check_dns(self.records, "example.org", resolve=lambda n, t: live.get((n, t), []))
        status = {c.title: c.status for c in checks}
        self.assertEqual(status["MX example.org"], doctor.OK)
        self.assertEqual(status["TXT example.org"], doctor.OK)
        self.assertEqual(status["TXT _dmarc.example.org"], doctor.FAIL)
        self.assertEqual(status["TXT v1-rsa-20261127._domainkey.example.org"], doctor.FAIL)
        self.assertEqual(status["CNAME mta-sts.example.org"], doctor.WARN)
        self.assertEqual(status["SRV _imaps._tcp.example.org"], doctor.WARN)

    def test_ptr_mismatch_fails(self):
        def resolve(name, rtype):
            return {"A": ["192.0.2.10"], "AAAA": [], "PTR": ["static.host.example.net."]}[rtype]
        checks, ips = doctor.check_addresses("mx.example.org", resolve=resolve)
        self.assertEqual(ips, ["192.0.2.10"])
        self.assertEqual([c.status for c in checks], [doctor.OK, doctor.FAIL])

    def test_blocklist_codes(self):
        listed = doctor.check_blocklist(["192.0.2.10"], resolve=lambda n, t: ["127.0.0.4"])
        refused = doctor.check_blocklist(["192.0.2.10"], resolve=lambda n, t: ["127.255.255.254"])
        clean = doctor.check_blocklist(["192.0.2.10"], resolve=lambda n, t: [])
        self.assertEqual([listed[0].status, refused[0].status, clean[0].status],
                         [doctor.FAIL, doctor.WARN, doctor.OK])


def _rr(name: bytes, rtype: int, rdata: bytes) -> bytes:
    return name + struct.pack("!HHIH", rtype, 1, 300, len(rdata)) + rdata


class DnsParserTests(unittest.TestCase):
    QNAME = b"\x07example\x03org\x00"
    PTR = b"\xc0\x0c"  # compression pointer to the question name

    def _msg(self, qtype: int, answers: list[bytes]) -> bytes:
        header = struct.pack("!HHHHHH", 1, 0x8180, 1, len(answers), 0, 0)
        return header + self.QNAME + struct.pack("!HH", qtype, 1) + b"".join(answers)

    def test_mx_with_compressed_target(self):
        msg = self._msg(15, [_rr(self.PTR, 15, struct.pack("!H", 10) + b"\x02mx" + self.PTR)])
        self.assertEqual(dnsutil._parse_answers(msg, 15), ["10 mx.example.org."])

    def test_txt_joins_character_strings(self):
        msg = self._msg(16, [_rr(self.PTR, 16, b"\x03abc\x02de")])
        self.assertEqual(dnsutil._parse_answers(msg, 16), ["abcde"])

    def test_cname_chain_is_skipped_for_a_query(self):
        msg = self._msg(1, [_rr(self.PTR, 5, b"\x03www" + self.PTR), _rr(self.PTR, 1, bytes([192, 0, 2, 1]))])
        self.assertEqual(dnsutil._parse_answers(msg, 1), ["192.0.2.1"])

    def test_reverse_name(self):
        self.assertEqual(dnsutil.reverse_name("192.0.2.10"), "10.2.0.192.in-addr.arpa")


class ConfigTests(unittest.TestCase):
    def test_roundtrip_and_permissions(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / ".env"
            cfg = Config()
            cfg["HMAIL_DOMAIN"] = "example.org"
            cfg["HMAIL_ADMIN_PASSWORD"] = "a=b=c"
            cfg.save(path)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            loaded = Config.load(path)
            self.assertEqual(loaded["HMAIL_ADMIN_PASSWORD"], "a=b=c")
            self.assertTrue(loaded.initialised)
            self.assertEqual(loaded["STALWART_VERSION"], cfg["STALWART_VERSION"])

    def test_missing_key_names_the_fix(self):
        with self.assertRaisesRegex(KeyError, "hmail init"):
            Config()["HMAIL_DOMAIN"]

    def test_secret_needs_no_quoting(self):
        self.assertRegex(new_secret(), r"^[A-Za-z0-9]+$")


class SnoozeTests(unittest.TestCase):
    def test_wake_time_reads_only_snooze_keywords(self):
        from worker.snooze import wake_time
        self.assertIsNone(wake_time({"$seen": True, "hmail-it-label": True}))
        self.assertIsNone(wake_time({"hmail-snooze-soon": True, "xhmail-snooze-5": True}))
        self.assertEqual(wake_time({"$seen": True, "hmail-snooze-1796000000": True}), 1796000000)
        # Two keywords should not happen; the earlier one wins so mail is never late.
        self.assertEqual(wake_time({"hmail-snooze-200": True, "hmail-snooze-100": True}), 100)


class FakeSpamServer:
    def __init__(self, junk=5.0, reject=0.0):
        self.settings = {"enable": True, "scoreSpam": junk, "scoreReject": reject}
        self.reloads = 0

    def get_singleton(self, obj):
        return dict(self.settings)

    def update(self, obj, obj_id, patch):
        self.settings.update(patch)

    def reload_settings(self):
        self.reloads += 1


class SpamPolicyTests(unittest.TestCase):
    def test_default_is_accept_everything(self):
        from cli import spam
        policy = spam.get(FakeSpamServer())
        self.assertEqual(policy, {"enabled": True, "junk": 5.0, "reject": None})
        self.assertIn("never", spam.describe(policy))

    def test_set_and_clear_reject(self):
        from cli import spam
        server = FakeSpamServer()
        self.assertEqual(spam.configure(server, reject=15)["reject"], 15.0)
        self.assertEqual((server.settings["scoreReject"], server.reloads), (15.0, 1))
        self.assertIsNone(spam.configure(server, reject_off=True)["reject"])
        self.assertEqual(server.settings["scoreReject"], 0.0)

    def test_reject_must_stay_above_junk(self):
        from cli import spam
        from cli.stalwart import StalwartError
        server = FakeSpamServer(reject=15.0)
        for change in ({"reject": 5}, {"reject": 4}, {"junk": 15}, {"junk": 0}):
            with self.assertRaises(StalwartError, msg=str(change)):
                spam.configure(server, **change)
        self.assertEqual((server.settings["scoreSpam"], server.settings["scoreReject"], server.reloads), (5.0, 15.0, 0))

    def test_setup_does_not_reload(self):
        from cli import spam
        server = FakeSpamServer()
        spam.configure(server, reject=20, reload=False)
        self.assertEqual((server.settings["scoreReject"], server.reloads), (20.0, 0))


class FakeAccountServer:
    """Just enough of the management API for cli.accounts: two domains, three accounts."""

    def __init__(self):
        self.domains = [{"id": "d1", "name": "example.org"}, {"id": "d2", "name": "example.net"}]
        self.accounts = [
            {"id": "a1", "@type": "User", "name": "admin", "domainId": "d1", "emailAddress": "admin@example.org",
             "roles": {"@type": "Admin"}, "aliases": {}, "credentials": {"0": {"@type": "Password"}}},
            {"id": "a2", "@type": "User", "name": "alice", "domainId": "d1", "emailAddress": "alice@example.org",
             "roles": {"@type": "User"}, "credentials": {"0": {"@type": "AppPassword"}, "1": {"@type": "Password"}},
             "aliases": {"0": {"name": "sales", "domainId": "d1"}, "1": {"name": "alice", "domainId": "d2"}}},
            {"id": "a3", "@type": "Group", "name": "staff", "domainId": "d1", "emailAddress": "staff@example.org"},
        ]
        self.updates, self.destroyed = [], []

    def get(self, obj, ids=None):
        return {"Domain": self.domains, "Account": self.accounts, "DkimSignature": []}[obj]

    def update(self, obj, obj_id, patch):
        self.updates.append((obj, obj_id, patch))

    def destroy(self, obj, ids):
        self.destroyed.append((obj, ids))


class AccountTests(unittest.TestCase):
    def setUp(self):
        from cli import accounts
        from cli.stalwart import StalwartError
        self.accounts, self.error, self.server = accounts, StalwartError, FakeAccountServer()

    def test_split_address(self):
        split = self.accounts.split_address
        self.assertEqual(split("Alice", "example.org"), ("alice", "example.org"))
        self.assertEqual(split("a.b-c@Example.NET.", "example.org"), ("a.b-c", "example.net"))
        for bad in ("", "a+b", "a b", ".a", "a.", "a@b", "a@@example.org", "a@-x.org"):
            with self.assertRaises(self.error, msg=bad):
                split(bad, "example.org")

    def test_edge_hosts_lists_primary_first(self):
        hosts = self.accounts.edge_hosts(["b.example", "example.org", "a.example"], "example.org").split(", ")
        self.assertEqual(len(hosts), 12)
        self.assertEqual(hosts[0], "autoconfig.example.org")
        self.assertEqual([h for h in hosts if h.startswith("mta-sts.")],
                         ["mta-sts.example.org", "mta-sts.a.example", "mta-sts.b.example"])

    def test_list_users_skips_groups_and_names_aliases(self):
        users = self.accounts.list_users(self.server)
        self.assertEqual([u["address"] for u in users], ["admin@example.org", "alice@example.org"])
        self.assertEqual(users[1]["aliases"], ["alice@example.net", "sales@example.org"])

    def test_find_user_matches_primary_addresses_only(self):
        find = self.accounts.find_user
        self.assertEqual(find(self.server, "ALICE", "example.org")["account"]["id"], "a2")
        with self.assertRaisesRegex(self.error, "no mailbox sales@example.org"):
            find(self.server, "sales", "example.org")

    def test_remove_alias_keeps_the_others(self):
        self.accounts.remove_alias(self.server, "alice", "sales", "example.org")
        self.assertEqual(self.server.updates, [("Account", "a2", {"aliases": {"0": {"name": "alice", "domainId": "d2"}}})])
        with self.assertRaisesRegex(self.error, "has no alias"):
            self.accounts.remove_alias(self.server, "alice", "nope", "example.org")

    def test_alias_on_unhosted_domain_names_the_fix(self):
        with self.assertRaisesRegex(self.error, "hmail domain add example.com"):
            self.accounts.add_alias(self.server, "alice", "alice@example.com", "example.org")

    def test_password_patch_targets_the_password_credential(self):
        self.accounts.set_password(self.server, "alice", "s3cret", "example.org")
        self.assertEqual(self.server.updates, [("Account", "a2", {"credentials/1/secret": "s3cret"})])

    def test_protected_accounts_and_domains_are_not_removed(self):
        with self.assertRaisesRegex(self.error, "administrator"):
            self.accounts.remove_user(self.server, "admin", "example.org")
        with self.assertRaisesRegex(self.error, "used by h-mail"):
            self.accounts.remove_user(self.server, "alice", "example.org", protected=("Alice@example.org",))
        with self.assertRaisesRegex(self.error, "primary"):
            self.accounts.remove_domain(self.server, "example.org", "example.org")
        with self.assertRaisesRegex(self.error, "alice@example.org"):
            self.accounts.remove_domain(self.server, "example.net", "example.org")
        self.assertEqual(self.server.destroyed, [])


class SharedEdgeTests(unittest.TestCase):
    def text(self, **extra):
        from cli import edge
        cfg = Config(HMAIL_EDGE_NETWORK="proxy-net", HMAIL_EDGE_CONTAINER="proxy", **extra)
        return edge.compose_text(cfg)

    def test_has_no_caddy_and_joins_the_proxy_network(self):
        text = self.text()
        self.assertNotIn("\n  caddy:\n", text)
        self.assertIn("name: proxy-net\n    external: true", text)
        self.assertIn('- "proxy:${HMAIL_MAIL_HOST}"', text)
        self.assertIn('caddy_0: "${HMAIL_MAIL_HOST}, ${HMAIL_EDGE_HOSTS}"', text)
        self.assertNotIn(".import", text)

    def test_imports_the_proxy_snippet_into_both_https_sites(self):
        text = self.text(HMAIL_EDGE_IMPORT="hardening")
        self.assertIn('caddy_0.import: "hardening"', text)
        self.assertIn('caddy.import: "hardening"', text)
        self.assertNotIn("caddy_1.import", text)


class FakeRelayServer:
    """The three management objects cli.relay touches."""

    def __init__(self):
        self.objects = {"MtaRoute": [{"id": "r1", "@type": "Mx", "name": "mx"}],
                        "MtaTlsStrategy": [{"id": "t1", "name": "default"}]}
        self.strategy = {"route": {"else": "'mx'"}, "tls": {"else": "'default'"}}
        self.reloads = 0

    def get(self, obj):
        return [dict(o) for o in self.objects[obj]]

    def get_singleton(self, obj):
        return dict(self.strategy)

    def create(self, obj, items):
        for value in items.values():
            self.objects[obj].append({"id": f"new{len(self.objects[obj])}", **value})

    def update(self, obj, obj_id, patch):
        if obj == "MtaOutboundStrategy":
            self.strategy.update(patch)
        else:
            next(o for o in self.objects[obj] if o["id"] == obj_id).update(patch)

    def destroy(self, obj, ids):
        self.objects[obj] = [o for o in self.objects[obj] if o["id"] not in ids]

    def reload_settings(self):
        self.reloads += 1


class RelayTests(unittest.TestCase):
    def test_off_by_default(self):
        from cli import relay
        self.assertIsNone(relay.get(FakeRelayServer()))
        self.assertIn("no relay", relay.describe(None))

    def test_set_change_and_remove(self):
        from cli import relay
        server = FakeRelayServer()
        state = relay.configure(server, "smtp.relay.example", user="u", password="p")
        self.assertEqual(state, {"host": "smtp.relay.example", "port": 587, "user": "u",
                                 "implicit_tls": False, "allow_invalid_cert": False})
        self.assertEqual(server.strategy["route"]["else"], "'hmail-relay'")
        self.assertEqual(server.strategy["route"]["match"]["0"]["then"], "'local'")
        tls = next(o for o in server.objects["MtaTlsStrategy"] if o["name"] == relay.NAME)
        self.assertEqual(tls["startTls"], "require")
        self.assertTrue(relay.configure(server, "smtp.relay.example", port=465, user="u", password="p")["implicit_tls"])
        self.assertEqual([len(v) for v in server.objects.values()], [2, 2])
        relay.disable(server)
        self.assertIsNone(relay.get(server))
        self.assertEqual([len(v) for v in server.objects.values()], [1, 1])
        self.assertEqual(server.strategy, {"route": relay.DIRECT_ROUTE, "tls": relay.DIRECT_TLS})

    def test_login_needs_both_parts(self):
        from cli import relay
        from cli.stalwart import StalwartError
        server = FakeRelayServer()
        for kwargs in ({"user": "u"}, {"password": "p"}, {"port": 0}):
            with self.assertRaises(StalwartError, msg=str(kwargs)):
                relay.configure(server, "smtp.relay.example", **kwargs)
        self.assertEqual(server.reloads, 0)

    def test_doctor_wants_the_relay_in_spf(self):
        record = doctor.Record("example.org", "TXT", "v=spf1 mx -all")
        plain = doctor.check_dns([record], "example.org", lambda n, t: ["v=spf1 mx -all"], relayed=True)
        extended = doctor.check_dns([record], "example.org",
                                    lambda n, t: ["v=spf1 mx include:spf.relay.example -all"], relayed=True)
        self.assertEqual((plain[0].status, extended[0].status), (doctor.FAIL, doctor.OK))


class FrontDoorTests(unittest.TestCase):
    KEYS = dict(private_key="PRIV", peer_public="PUB", preshared="PSK", tunnel_net="10.99.25.0/30")

    def test_x25519_matches_rfc_7748(self):
        from cli import front
        private = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        public = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
        self.assertEqual(front.x25519(private).hex(), public)
        theirs = bytes.fromhex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
        self.assertEqual(front.x25519(private, theirs).hex(),
                         "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")

    def test_tunnel_addresses(self):
        from cli import front
        from cli.stalwart import StalwartError
        self.assertEqual(front.addresses("10.99.25.0/30"), ("10.99.25.1", "10.99.25.2", 30))
        for bad in ("8.8.8.0/30", "10.0.0.0/32", "fd00::/64"):
            with self.assertRaises(StalwartError, msg=bad):
                front.addresses(bad)

    def test_home_routes_only_port_25_into_the_tunnel(self):
        from cli import front
        conf = front.home_conf(**self.KEYS, endpoint="203.0.113.5", port=51820)
        self.assertIn("Address = 10.99.25.2/30", conf)
        self.assertIn("Table = off", conf)
        self.assertIn("ip rule add priority 2525 ipproto 6 dport 25 lookup 2525", conf)
        self.assertIn("MTU = 1420", conf)
        self.assertIn("throw 192.168.0.0/16 table 2525", conf)
        self.assertIn("Endpoint = 203.0.113.5:51820", conf)
        self.assertIn("PersistentKeepalive", conf)

    def test_vps_lets_the_home_use_port_25_only(self):
        from cli import front
        conf = front.vps_conf(**self.KEYS, port=51820)
        ups = [line for line in conf.splitlines() if line.startswith("PostUp = iptables -I FORWARD 1")]
        # Each is inserted at the top, so the catch-all drop written first ends up last.
        self.assertTrue(ups[0].endswith("-i %i -j DROP"))
        self.assertIn("-s 10.99.25.2 -p tcp --dport 25 -j ACCEPT", ups[1])
        self.assertIn("AllowedIPs = 10.99.25.2/32", conf)
        self.assertIn("SNAT --to-source @LOCAL_IP@", conf)
        self.assertEqual(conf.count("PostUp = iptables"), conf.count("PostDown = iptables"))

    def test_haproxy_announces_clients_on_mail_ports(self):
        from cli import front
        plain = front.haproxy_cfg("203.0.113.5", "10.99.25.2", web_proxy=False)
        self.assertEqual(plain.count("send-proxy-v2"), len(front.MAIL_PORTS))
        self.assertIn("bind 203.0.113.5:443\n    server home 10.99.25.2:443\n", plain)
        both = front.haproxy_cfg("203.0.113.5", "10.99.25.2", web_proxy=True)
        self.assertEqual(both.count("send-proxy-v2"), len(front.MAIL_PORTS + front.WEB_PORTS))

    def test_a_vps_with_its_own_caddy_keeps_the_web_ports(self):
        from cli import edge, front
        script = front.vps_script(public_ip="203.0.113.5", tunnel_net="10.99.25.0/30", port=51821, web_proxy=False,
                                  wg_conf="", web=front.WEB_CADDY, hosts=["mx.example.org", "mail.example.org"])
        self.assertIn('PORTS="25 465 587 993"', script)
        self.assertNotIn(":443", script)
        self.assertIn("mx.example.org, mail.example.org {\n\treverse_proxy 10.99.25.2:80\n}", script)
        self.assertIn("import $CADDY_SITES", script)
        # Behind an existing proxy at home, the sites become HTTP for the front door alone.
        cfg = Config(HMAIL_EDGE_NETWORK="edge", HMAIL_EDGE_CONTAINER="proxy", HMAIL_FRONT_WEB="caddy",
                     HMAIL_FRONT_NET="10.99.25.0/30", HMAIL_EDGE_HOSTS="autoconfig.example.org, mta-sts.example.org")
        text = edge.compose_text(cfg)
        self.assertIn('caddy_0: "http://${HMAIL_MAIL_HOST}, http://autoconfig.example.org, '
                      'http://mta-sts.example.org"', text)
        self.assertEqual(text.count('"not remote_ip 10.99.25.1"'), 2)
        self.assertNotIn("external_links", text)
        self.assertNotIn("caddy_1", text)
        self.assertEqual(text.count('reverse_proxy.header_up: "X-Forwarded-For {client_ip}"'), 2)
        # Without that mode nothing changes.
        cfg.pop("HMAIL_FRONT_WEB")
        self.assertIn("external_links", edge.compose_text(cfg))

    def test_webmail_server_reaches_the_mail_server_directly(self):
        # In no layout may the webmail's own server depend on the public JMAP URL:
        # where it cannot connect to it, no sign-in outlives a reload.
        from cli import edge
        compose = (Path(__file__).resolve().parent.parent / "compose.yaml").read_text()
        webmail = compose.split("\n  webmail:\n")[1].split("\n  worker:\n")[0]
        self.assertIn("JMAP_INTERNAL_SERVER_URL: http://stalwart:8080\n", webmail)
        # Every layout's webmail service extends that one.
        self.assertIn("webmail:\n    extends:\n      file: compose.yaml\n      service: webmail",
                      edge.compose_text(Config(HMAIL_EDGE_NETWORK="edge", HMAIL_EDGE_CONTAINER="proxy")))

    def test_mail_server_is_given_a_validating_resolver(self):
        # DANE stays on, so a resolver that only half does DNSSEC would stop all outgoing mail.
        from cli import bootstrap
        from cli.stalwart import StalwartError

        class Server:
            def __init__(self):
                self.resolver = {"@type": "System", "attempts": 2, "id": "singleton"}
                self.ready = 0

            def get_singleton(self, obj):
                return dict(self.resolver)

            def update(self, obj, obj_id, patch):
                self.resolver = {**self.resolver, **patch}

            def wait_ready(self, seconds):
                self.ready += 1

        class Runtime:
            starts = 0

            def start_stalwart(self):
                self.starts += 1

        server, runtime = Server(), Runtime()
        self.assertEqual(bootstrap.ensure_resolver(Config(), runtime, server), "cloudflare")
        self.assertEqual((server.resolver["@type"], server.resolver["useTls"]), ("Cloudflare", True))
        # The mail server tests its resolver only at start, so it is restarted: once.
        self.assertEqual((runtime.starts, server.ready), (1, 1))
        self.assertIsNone(bootstrap.ensure_resolver(Config(), runtime, server))
        self.assertEqual(runtime.starts, 1)
        self.assertEqual(bootstrap.set_resolver(server, Config(HMAIL_DNS_RESOLVER="Quad9")), "quad9")
        self.assertEqual(bootstrap.set_resolver(server, Config(HMAIL_DNS_RESOLVER="system")), "system")
        self.assertEqual(bootstrap.resolver_choice(Config(HMAIL_RUNTIME="native")), "system")
        with self.assertRaises(StalwartError):
            bootstrap.resolver_choice(Config(HMAIL_DNS_RESOLVER="my-router"))

    def test_mx_priority_is_not_compared(self):
        record = doctor.Record("example.org", "MX", "10 mx.example.org.")
        ok = doctor.check_dns([record], "example.org", lambda n, t: ["1 MX.example.org."])
        self.assertEqual(ok[0].status, doctor.OK)
        bad = doctor.check_dns([record], "example.org", lambda n, t: ["10 other.example.org."])
        self.assertEqual(bad[0].status, doctor.FAIL)

    def test_ipv6_is_accepted_on_the_front_door_too(self):
        from cli import front
        cfg = front.haproxy_cfg("203.0.113.5", "10.99.25.2", web_proxy=False, web=False, bind6="2001:db8::5")
        self.assertIn("bind 203.0.113.5:25\n    bind [2001:db8::5]:25\n    server home 10.99.25.2:25 send-proxy-v2\n", cfg)
        self.assertEqual(cfg.count("bind [2001:db8::5]:"), len(front.MAIL_PORTS))
        door = {"public_ip": "203.0.113.5", "public_ip6": "2001:db8::5"}
        for ips in (["203.0.113.5"], ["203.0.113.5", "2001:db8:0::5"]):
            self.assertEqual(doctor.check_front("mx.example.org", ips, door).status, doctor.OK)
        for ips in (["2001:db8::5"], ["203.0.113.5", "2001:db8::6"]):
            self.assertEqual(doctor.check_front("mx.example.org", ips, door).status, doctor.FAIL)
        # Reverse DNS of an address that only receives is not checked.
        answers = {("mx.example.org", "A"): ["203.0.113.5"], ("mx.example.org", "AAAA"): ["2001:db8::5"],
                   ("5.113.0.203.in-addr.arpa", "PTR"): ["mx.example.org."]}
        checks, ips = doctor.check_addresses("mx.example.org", lambda n, t: answers[(n, t)], reverse_v6=False)
        self.assertEqual(len(ips), 2)
        self.assertTrue(all(c.status == doctor.OK for c in checks), checks)

    def test_files_are_private_and_keys_pair_up(self):
        import base64
        from cli import front
        with tempfile.TemporaryDirectory() as tmp:
            conf, script = front.write_files(Config(), public_ip="203.0.113.5", endpoint="203.0.113.5", port=51820,
                                             tunnel_net="10.99.25.0/30", web_proxy=True, directory=Path(tmp) / "front")
            self.assertEqual([p.stat().st_mode & 0o777 for p in (conf, script, conf.parent)], [0o600, 0o600, 0o700])
            home, vps = conf.read_text(), script.read_text()

            def field(text, name):
                return next(line.split(" = ", 1)[1] for line in text.splitlines() if line.startswith(name + " = "))

            for mine, theirs in ((home, vps), (vps, home)):
                private = base64.b64decode(field(mine, "PrivateKey"))
                self.assertEqual(base64.b64encode(front.x25519(private)).decode(), field(theirs, "PublicKey"))
            self.assertEqual(field(home, "PresharedKey"), field(vps, "PresharedKey"))
            self.assertTrue(vps.startswith("#!/usr/bin/env bash"))
            self.assertIn("PUBLIC_IP=203.0.113.5", vps)

    def test_networkd_is_told_to_keep_the_port_25_rule(self):
        import subprocess
        from cli import front
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "networkd.conf.d" / "hmail-front.conf"
            command = front.networkd_command().replace(front.NETWORKD_DROPIN.rsplit("/", 1)[0], str(target.parent))
            subprocess.run(["sh", "-c", command], check=True)
            self.assertEqual(target.read_text(), front.NETWORKD_CONF)
        self.assertIn("[Network]\nManageForeignRoutingPolicyRules=no\nManageForeignRoutes=no\n", front.NETWORKD_CONF)

    def test_doctor_notices_mail_leaving_beside_the_front_door(self):
        # The routing rule that sends port 25 into the tunnel can go missing on a
        # running server; mail then leaves from the machine's own address.
        import socket
        import threading
        from unittest import mock

        def greeter(listener, seen_ip):
            conn, _ = listener.accept()
            with conn:
                conn.sendall(b"220 mx.example.net ESMTP\r\n")
                if conn.recv(200).startswith(b"EHLO mx.example.org"):
                    conn.sendall(f"250-mx.example.net at your service, [{seen_ip}]\r\n250 SMTPUTF8\r\n".encode())
                    conn.recv(200)

        connect = socket.create_connection
        for seen_ip, status, words in (("203.0.113.5", doctor.OK, "from the front door's address"),
                                       ("198.51.100.7", doctor.FAIL, "leaves from 198.51.100.7, not through the front door")):
            with socket.create_server(("127.0.0.1", 0)) as listener:
                threading.Thread(target=greeter, args=(listener, seen_ip), daemon=True).start()
                port = listener.getsockname()[1]
                with mock.patch("socket.create_connection", lambda addr, timeout=None: connect(("127.0.0.1", port), timeout)):
                    check = doctor.check_outbound_25("example.net", resolve=lambda name, rtype: ["10 mx.example.net."],
                                                     expect_ip="203.0.113.5", helo="mx.example.org")
            self.assertEqual(check.status, status, check)
            self.assertIn(words, check.title + " " + (check.detail or ""))

    def test_doctor_wants_the_mail_host_on_the_front_door(self):
        door = {"public_ip": "203.0.113.5"}
        self.assertEqual(doctor.check_front("mx.example.org", ["203.0.113.5"], door).status, doctor.OK)
        for ips in (["198.51.100.1"], ["203.0.113.5", "198.51.100.1"]):
            self.assertEqual(doctor.check_front("mx.example.org", ips, door).status, doctor.FAIL)



class CheckKeyTests(unittest.TestCase):
    """Monitoring labels a check by its key, which must not change with the outcome."""

    def test_dns_keys_are_the_same_whether_the_record_is_right_or_wrong(self):
        records = doctor.parse_zone(ZONE)
        right = {(r.name, r.type): [r.value] for r in records}
        good = doctor.check_dns(records, "example.org", lambda n, t: right.get((n, t), []))
        bad = doctor.check_dns(records, "example.org", lambda n, t: [])
        self.assertEqual({c.status for c in good}, {doctor.OK})
        self.assertNotIn(doctor.OK, {c.status for c in bad})
        self.assertEqual([c.key for c in good], [c.key for c in bad])
        self.assertEqual(good[0].key, "MX example.org")
        self.assertEqual({c.kind for c in good}, {"dns"})
        self.assertEqual(len({c.key for c in good}), len(records))

    def test_address_and_blocklist_keys(self):
        answers = {("mx.example.org", "A"): ["203.0.113.5"], ("mx.example.org", "AAAA"): [],
                   ("5.113.0.203.in-addr.arpa", "PTR"): ["mx.example.org."]}
        checks, ips = doctor.check_addresses("mx.example.org", lambda n, t: answers[(n, t)])
        self.assertEqual([(c.key, c.kind) for c in checks],
                         [("address mx.example.org", "dns"), ("PTR 203.0.113.5", "send")])
        listed = doctor.check_blocklist(["2001:db8::1", "203.0.113.5"], resolve=lambda n, t: ["127.0.0.2"])
        self.assertEqual([(c.key, c.status) for c in listed], [("blocklist 203.0.113.5", doctor.FAIL)])

    def test_inbound_smtp_check_reads_the_greeting(self):
        import socket
        import threading
        for greeting, status in ((b"220 mx.example.org ESMTP\r\n", doctor.OK), (b"554 go away\r\n", doctor.FAIL)):
            with socket.create_server(("127.0.0.1", 0)) as listener:
                port = listener.getsockname()[1]

                def answer():
                    conn, _ = listener.accept()
                    conn.sendall(greeting)
                    conn.close()
                threading.Thread(target=answer, daemon=True).start()
                check = doctor.check_smtp_inbound("127.0.0.1", port, timeout=5)
            self.assertEqual((check.status, check.key, check.kind), (status, f"SMTP 127.0.0.1:{port}", "reach"))
        self.assertEqual(doctor.check_smtp_inbound("127.0.0.1", port, timeout=2).status, doctor.FAIL)


class MetricsFormatTests(unittest.TestCase):
    def test_render(self):
        from worker.metrics import Metric, render
        m = Metric("hmail_check_status", "Outcome.")
        m.set(2, check='TXT "x"\\y', kind="dns")
        m.set(0, check="MX example.org", kind="dns")
        m.set(1, check="MX example.org", kind="dns")
        counter = Metric("hmail_snooze_woken_total", "Woken.", "counter")
        counter.inc()
        counter.inc(2)
        self.assertEqual(render([m, counter, Metric("hmail_empty", "No samples.")]), (
            "# HELP hmail_check_status Outcome.\n# TYPE hmail_check_status gauge\n"
            'hmail_check_status{check="TXT \\"x\\"\\\\y",kind="dns"} 2\n'
            'hmail_check_status{check="MX example.org",kind="dns"} 1\n'
            "# HELP hmail_snooze_woken_total Woken.\n# TYPE hmail_snooze_woken_total counter\n"
            "hmail_snooze_woken_total 3\n"))

    def test_merge_keeps_a_family_from_the_first_source_only(self):
        from worker.exporter import merge
        ours = "# HELP hmail_up Up.\n# TYPE hmail_up gauge\nhmail_up 1\n"
        caddy = ("# HELP go_goroutines Goroutines.\n# TYPE go_goroutines gauge\ngo_goroutines 12\n"
                 "# TYPE caddy_requests_total counter\ncaddy_requests_total{code=\"200\"} 5\n")
        other = ("# TYPE go_goroutines gauge\ngo_goroutines 40\n\n"
                 "# TYPE haproxy_up gauge\nhaproxy_up 1\n# EOF\n")
        merged = merge([ours, caddy, other])
        self.assertEqual(merged.count("go_goroutines "), 3)       # HELP, TYPE and one sample
        self.assertIn("go_goroutines 12\n", merged)
        self.assertNotIn("go_goroutines 40", merged)
        self.assertIn("haproxy_up 1\n", merged)
        self.assertIn('caddy_requests_total{code="200"} 5\n', merged)
        self.assertNotIn("EOF", merged)
        self.assertEqual(merge([]), "")

    def test_queue_times(self):
        from worker.exporter import parse_time
        self.assertEqual(parse_time("2026-12-09T10:00:00Z"), 1796810400.0)
        self.assertEqual(parse_time("2026-12-09T10:00:00.123456Z"), 1796810400.0)
        self.assertIsNone(parse_time(None))


class FakeMonitoredServer:
    def __init__(self, permissions=None):
        self.account = {"id": "w1", "emailAddress": "hmail-worker@example.org",
                        "permissions": permissions or {"@type": "Merge", "disabledPermissions": {},
                                                       "enabledPermissions": {"impersonate": True}}}
        self.updates, self.reloads = [], 0

    def get(self, obj, ids=None):
        return [self.account, {"id": "u1", "emailAddress": "alice@example.org"}] if obj == "Account" else []

    def update(self, obj, obj_id, patch):
        self.updates.append((obj, obj_id, patch))
        if obj == "Account":
            self.account.update(patch)

    def reload_settings(self):
        self.reloads += 1


class MonitoringTests(unittest.TestCase):
    BASE = dict(HMAIL_DOMAIN="example.org", HMAIL_MAIL_HOST="mx.example.org", HMAIL_WEB_HOST="mail.example.org",
                HMAIL_METRICS_SECRET="s3cret")

    def test_off_until_set_up(self):
        from cli import monitoring
        self.assertIsNone(monitoring.get(Config()))
        self.assertIn("off", monitoring.describe(Config()))

    def test_grant_adds_read_permissions_and_keeps_the_rest(self):
        from cli import monitoring
        from cli.stalwart import StalwartError
        server = FakeMonitoredServer()
        monitoring.grant(server, "HMAIL-worker@example.org")
        allowed = server.account["permissions"]["enabledPermissions"]
        self.assertTrue(allowed["impersonate"])
        self.assertTrue(all(allowed[p] for p in monitoring.READ_PERMISSIONS))
        self.assertFalse(any("Update" in p or "Create" in p or "Destroy" in p for p in monitoring.READ_PERMISSIONS))
        monitoring.grant(server, "hmail-worker@example.org")
        self.assertEqual(len(server.updates), 1)      # nothing to do the second time
        with self.assertRaises(StalwartError):
            monitoring.grant(server, "nobody@example.org")

    def test_enable_sets_a_password_on_the_endpoint(self):
        from cli import monitoring
        server = FakeMonitoredServer()
        monitoring.enable(server, "s3cret")
        self.assertEqual(server.updates, [("Metrics", "singleton", {"prometheus": {
            "@type": "Enabled", "authUsername": "prometheus", "authSecret": {"@type": "Value", "secret": "s3cret"}}})])
        self.assertEqual(server.reloads, 1)

    def test_bundled_stack(self):
        from cli import monitoring
        cfg = Config(**self.BASE)
        generated = monitoring.files(cfg)
        compose = generated["compose.monitoring.yaml"]
        for service in ("stalwart", "worker", "caddy"):
            self.assertIn(f"  {service}:\n    networks: [metrics]\n", compose)
        for service in ("exporter", "prometheus", "node-exporter", "grafana"):
            self.assertIn(f"\n  {service}:\n", compose)
        self.assertNotIn("alertmanager", compose)
        # The exporter stays off the network where the mail hostname means Caddy.
        self.assertIn("    depends_on: [stalwart]\n    networks: [metrics]\n", compose)
        self.assertIn('"127.0.0.1:3000:3000"', compose)
        self.assertNotIn("s3cret", "".join(generated.values()))
        self.assertIn("worker=http://worker:9102/metrics,caddy=http://caddy:9180/metrics", compose)
        self.assertIn('targets: ["exporter:9105"]', generated["monitoring/prometheus.yml"])
        self.assertNotIn("alertmanagers", generated["monitoring/prometheus.yml"])
        self.assertIn("HmailDiskSpaceLow", generated["monitoring/alerts.yml"])
        self.assertIn("monitoring/grafana/dashboards/hmail.json", generated)

    def test_alert_webhook_adds_alertmanager(self):
        from cli import monitoring
        cfg = Config(**self.BASE, HMAIL_ALERT_WEBHOOK="https://hooks.example.net/x", HMAIL_GRAFANA_PORT="3100")
        generated = monitoring.files(cfg)
        self.assertIn("\n  alertmanager:\n", generated["compose.monitoring.yaml"])
        self.assertIn("  alertmanager-data:\n", generated["compose.monitoring.yaml"])
        self.assertIn('"127.0.0.1:3100:3000"', generated["compose.monitoring.yaml"])
        self.assertIn('targets: ["alertmanager:9093"]', generated["monitoring/prometheus.yml"])
        self.assertIn('url: "https://hooks.example.net/x"', generated["monitoring/alertmanager.yml"])

    def test_existing_prometheus_on_the_shared_proxy_network(self):
        from cli import monitoring
        cfg = Config(**self.BASE, HMAIL_MONITOR_NETWORK="proxy-net", HMAIL_EDGE_NETWORK="proxy-net",
                     HMAIL_EDGE_CONTAINER="proxy", HMAIL_FRONT_IP="203.0.113.5",
                     HMAIL_FRONT_ENDPOINT="203.0.113.5:51820", HMAIL_FRONT_NET="10.99.25.0/30")
        generated = monitoring.files(cfg)
        compose = generated["compose.monitoring.yaml"]
        for absent in ("prometheus:", "grafana:", "node-exporter:", "\n  caddy:", "\n  scrape:", "volumes:"):
            self.assertNotIn(absent, compose)
        # Already declared by compose.edge.yaml; declaring the network twice would not start.
        self.assertIn("    networks: [metrics, edge]\n", compose)
        self.assertIn("worker=http://worker:9102/metrics,front=http://10.99.25.1:8405/metrics", compose)
        self.assertEqual(set(generated), {"compose.monitoring.yaml", "monitoring/alerts.yml",
                                          "monitoring/scrape-job.yml", "monitoring/dashboard.json"})
        self.assertIn('targets: ["hmail-exporter-1:9105"]', generated["monitoring/scrape-job.yml"])
        self.assertNotIn("HmailDiskSpaceLow", generated["monitoring/alerts.yml"])

    def test_existing_prometheus_on_another_network(self):
        from cli import monitoring
        compose = monitoring.compose_text(Config(**self.BASE, HMAIL_MONITOR_NETWORK="monitoring_default"))
        self.assertIn("    networks: [metrics, scrape]\n", compose)
        self.assertIn("  scrape:\n    name: monitoring_default\n    external: true\n", compose)

    def test_checks_ask_a_resolver_outside_docker(self):
        import os
        from unittest import mock
        from cli import monitoring
        with tempfile.TemporaryDirectory() as d:
            stub, real = Path(d) / "stub", Path(d) / "real"
            stub.write_text("nameserver 127.0.0.53\noptions edns0\n")
            real.write_text("nameserver 192.0.2.53\nnameserver ::1\nnameserver 2001:db8::53\n")
            self.assertEqual(monitoring.host_resolvers((str(stub), str(real))), ["192.0.2.53", "2001:db8::53"])
            self.assertEqual(monitoring.host_resolvers((str(real), str(stub))), ["192.0.2.53", "2001:db8::53"])
            self.assertEqual(monitoring.host_resolvers((str(stub), str(Path(d) / "missing"))), [])
            with mock.patch.dict(os.environ, {"HMAIL_RESOLVERS": "192.0.2.1, 192.0.2.2"}):
                self.assertEqual(dnsutil.system_resolvers(), ["192.0.2.1", "192.0.2.2"])
                self.assertEqual(dnsutil.system_resolvers(str(stub)), ["127.0.0.53"])
        self.assertIn("HMAIL_RESOLVERS: ${HMAIL_RESOLVERS}", monitoring.compose_text(Config(**self.BASE)))

    def test_connection_checks_use_the_address_dns_gives(self):
        import socket
        with socket.create_server(("127.0.0.1", 0)) as listener:
            port = listener.getsockname()[1]
            asked = []

            def resolve(name, rtype):
                asked.append((name, rtype))
                return ["127.0.0.1"] if rtype == "A" else []
            # A name the system could never look up, reached at the address DNS gave.
            doctor._open("mx.h-mail-test.invalid", port, 5, resolve).close()
            self.assertEqual(asked, [("mx.h-mail-test.invalid", "A"), ("mx.h-mail-test.invalid", "AAAA")])

    def test_direct_calls_to_the_mail_server_carry_x_forwarded_for(self):
        # Without the header the mail server logs a warning for every request.
        import http.server
        import threading
        from cli import stalwart
        from worker import exporter
        seen = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append((self.path, self.headers.get("X-Forwarded-For")))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"{}")

            def log_message(self, *args):
                pass

        with http.server.HTTPServer(("127.0.0.1", 0), Handler) as httpd:
            threading.Thread(target=httpd.serve_forever, daemon=True).start()
            port = httpd.server_address[1]
            url = f"http://127.0.0.1:{port}"
            # Over loopback there is no header: the mail server refuses a loopback address in it.
            stalwart._own_addresses.pop(("127.0.0.1", port), None)
            stalwart.Stalwart(url, "user", "password").session()
            # As from another container, whose own address towards the server is not loopback.
            stalwart._own_addresses[("127.0.0.1", port)] = "172.18.0.5"
            try:
                stalwart.Stalwart(url, "user", "password").session()
                exporter.fetch(url + "/metrics/prometheus", ("prometheus", "s3cret"))
            finally:
                del stalwart._own_addresses[("127.0.0.1", port)]
            httpd.shutdown()
        self.assertEqual(seen, [("/jmap/session", None), ("/jmap/session", "172.18.0.5"),
                                ("/metrics/prometheus", "172.18.0.5")])
        # A name that does not resolve (the server is not up yet) gives no header and is not remembered.
        self.assertEqual(stalwart.forwarded_for("http://stalwart.h-mail-test.invalid:8080"), {})
        self.assertNotIn(("stalwart.h-mail-test.invalid", 8080), stalwart._own_addresses)

    def test_compose_file_list(self):
        from cli import monitoring
        self.assertEqual(monitoring.compose_files(Config(), on=True), "compose.yaml:compose.monitoring.yaml")
        edge = Config(COMPOSE_FILE="compose.edge.yaml")
        self.assertEqual(monitoring.compose_files(edge, on=True), "compose.edge.yaml:compose.monitoring.yaml")
        both = Config(COMPOSE_FILE="compose.edge.yaml:compose.monitoring.yaml")
        self.assertEqual(monitoring.compose_files(both, on=True), "compose.edge.yaml:compose.monitoring.yaml")
        self.assertEqual(monitoring.compose_files(both, on=False), "compose.edge.yaml")
        self.assertEqual(monitoring.compose_files(Config(COMPOSE_FILE="compose.yaml:compose.monitoring.yaml"), on=False),
                         "compose.yaml")

    def test_dashboard_and_rules_use_metrics_that_exist(self):
        """Every hmail_* name in the rules and dashboard is one the exporter or worker defines."""
        import json
        import re
        from cli import monitoring
        root = Path(__file__).resolve().parent.parent
        defined = set(re.findall(r'Metric\(\s*"(hmail_[a-z_]+)"',
                                 "".join((root / "worker" / f).read_text() for f in ("exporter.py", "__main__.py"))))
        board = monitoring.dashboard()
        used = set(re.findall(r"hmail_[a-z_]+", json.dumps(board) + monitoring.alert_rules(host=True)))
        self.assertTrue(defined)
        self.assertEqual(used - defined, set())
        self.assertEqual(len({p["id"] for p in board["panels"]}), len(board["panels"]))
        for panel in board["panels"]:
            self.assertLessEqual(panel["gridPos"]["x"] + panel["gridPos"]["w"], 24)

    def test_front_door_haproxy_serves_metrics_on_the_tunnel_address_only(self):
        from cli import front
        cfg = front.haproxy_cfg("203.0.113.5", "10.99.25.2", web_proxy=False, metrics="10.99.25.1")
        self.assertIn("frontend metrics\n    mode http\n    bind 10.99.25.1:8405\n", cfg)
        self.assertNotIn("203.0.113.5:8405", cfg)
        self.assertNotIn("frontend metrics", front.haproxy_cfg("203.0.113.5", "10.99.25.2", web_proxy=False))
        script = front.vps_script(public_ip="203.0.113.5", tunnel_net="10.99.25.0/30", port=51820,
                                  web_proxy=False, wg_conf="")
        self.assertIn("bind 10.99.25.1:8405", script)


if __name__ == "__main__":
    unittest.main()
