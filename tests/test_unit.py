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
        self.assertEqual([c.status for c in checks], [doctor.FAIL])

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


if __name__ == "__main__":
    unittest.main()
