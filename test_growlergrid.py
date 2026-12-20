#!/usr/bin/env python3
"""Automated tests for GrowlerGrid v2. Run:  python3 -m unittest -v"""
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

import growlergrid as gg

HERE = os.path.dirname(os.path.abspath(__file__))


def fl4(src, dst="203.0.113.1", dport=22, action="block", direction="in", proto="tcp"):
    """A real-format OPNsense filterlog line (RFC5424 syslog, IPv4)."""
    pnum = "6" if proto == "tcp" else "17"
    return ('<134>1 2026-12-20T10:00:00-05:00 fw.local filterlog 4242 - '
            '[meta sequenceId="9"] 5,,,02f4bab031b57d1e30553ce08e0ec131,igb0,match,'
            '%s,%s,4,0x0,,52,3711,0,DF,%s,%s,60,%s,%s,51000,%d,0,S,1,,64240,,mss'
            % (action, direction, pnum, proto, src, dst, dport))


def fl6(src, dst="2001:db8::1", dport=443):
    return ('<134>1 2026-12-20T10:00:00-05:00 fw filterlog 1 - [meta sequenceId="1"] '
            '5,,,abc,igb0,match,block,in,6,0x00,0x00000,64,tcp,6,80,%s,%s,40000,%d,0,S,1,,64800,,mss'
            % (src, dst, dport))


def ssh_fail(ip, user="root"):
    return "Dec 20 10:00:00 fw sshd[99]: Failed password for %s from %s port 51515 ssh2" % (user, ip)


def http(ip, status=200, path="/", ua="Mozilla/5.0"):
    return '%s - - [20/Dec/2026:10:00:00 +0000] "GET %s HTTP/1.1" %d 512 "-" "%s"' % (
        ip, path, status, ua)


class FakeRunner:
    def __init__(self, rc=0):
        self.calls = []
        self.kwargs = []
        self.rc = rc

    def __call__(self, args, **kw):
        self.calls.append(list(args))
        self.kwargs.append(kw)
        return subprocess.CompletedProcess(args, self.rc, b"", b"")


def make_col(d, policy=None, enforcer=None, asn=None, wl=(), **tkw):
    return gg.Collector(gg.BanTable(**tkw), gg.Whitelist(extra_cidrs=wl),
                        gg.BlocklistEmitter(os.path.join(d, "bl.txt")),
                        gg.RingLog(os.path.join(d, "r.log"), max_bytes=1 << 20),
                        policy=policy or gg.Policy(), asn=asn, enforcer=enforcer)


def blocklist(col):
    with open(col.emitter.path) as fh:
        return [l.strip() for l in fh if l.strip() and not l.startswith("#")]


# ==========================================================================
# v1 behaviour (kept, adjusted where v2 deliberately changed it)
# ==========================================================================

class WhitelistTests(unittest.TestCase):
    def test_rfc1918_and_loopback_always_whitelisted(self):
        wl = gg.Whitelist()
        for ip in ("127.0.0.1", "10.1.2.3", "192.168.1.1", "172.16.5.5", "::1",
                   "100.64.1.1", "fd00::5"):
            self.assertTrue(wl.contains(ip), ip)

    def test_public_ip_not_whitelisted(self):
        wl = gg.Whitelist()
        self.assertFalse(wl.contains("8.8.8.8"))
        self.assertFalse(wl.contains("2606:4700:4700::1111"))

    def test_extra_cidr_and_bad_entry_ignored(self):
        wl = gg.Whitelist(extra_cidrs=["203.0.113.0/24", "not-a-cidr"])
        self.assertTrue(wl.contains("203.0.113.44"))
        self.assertFalse(wl.contains("203.0.114.1"))
        self.assertEqual(wl.rejected, ["not-a-cidr"])

    def test_ipv4_mapped_ipv6_is_unwrapped(self):
        self.assertTrue(gg.Whitelist().contains("::ffff:10.0.0.5"))

    def test_overlaps(self):
        wl = gg.Whitelist(extra_cidrs=["198.51.100.77/32"])
        self.assertTrue(wl.overlaps("198.51.100.0/24"))
        self.assertFalse(wl.overlaps("198.51.101.0/24"))
        self.assertTrue(wl.overlaps("garbage"))          # unparseable -> protected


class BanTableTests(unittest.TestCase):
    def test_progressive_escalation(self):
        t = gg.BanTable(tiers=(10, 100, 1000))
        self.assertEqual(t.observe("1.2.3.4", now=0).expires_at, 10)
        self.assertEqual(t.observe("1.2.3.4", now=0).expires_at, 110)
        self.assertEqual(t.observe("1.2.3.4", now=0).expires_at, 1110)
        self.assertEqual(t.observe("1.2.3.4", now=0).expires_at, 2110)   # clamps

    def test_decay_removes_expired(self):
        t = gg.BanTable(tiers=(10,), forget_after=0)
        t.observe("9.9.9.9", now=0)
        self.assertEqual(t.decay(now=5), 0)
        self.assertEqual(len(t.active(now=5)), 1)
        self.assertEqual(t.decay(now=11), 1)
        self.assertEqual(len(t), 0)

    def test_empty_or_bad_tiers_rejected(self):
        for bad in ((), (0,), (-5,)):
            with self.assertRaises(ValueError):
                gg.BanTable(tiers=bad)

    def test_serialization_round_trip(self):
        t = gg.BanTable(tiers=(3600,))
        t.observe("5.5.5.5", now=0)
        t.observe("6.6.6.6", now=0)
        data = t.to_dict()
        t2 = gg.BanTable(tiers=(3600,))
        t2.load_dict(data, now=1)
        self.assertEqual(len(t2.active(now=1)), 2)
        t3 = gg.BanTable(tiers=(3600,), forget_after=0)
        t3.load_dict(data, now=10_000)
        self.assertEqual(len(t3), 0)                       # expired, not remembered

    def test_ban_horizon_is_capped(self):
        t = gg.BanTable(tiers=(3600,), max_horizon=86400, forget_after=0)
        for _ in range(100):
            rec = t.observe("6.6.6.6", now=0)
        self.assertLessEqual(rec.expires_at, 86400)
        self.assertEqual(t.decay(now=86401), 1)


class RingLogTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.p = os.path.join(self.d, "ring.log")

    def test_never_exceeds_hard_cap(self):
        ring = gg.RingLog(self.p, max_bytes=4096)
        for i in range(20000):
            ring.append("line %d padding-padding-padding-padding" % i)
            self.assertLessEqual(ring.size(), 4096)

    def test_keeps_most_recent_lines(self):
        ring = gg.RingLog(self.p, max_bytes=2048)
        for i in range(5000):
            ring.append("entry-%05d" % i)
        text = ring.read_text()
        self.assertIn("entry-04999", text)
        self.assertNotIn("entry-00000", text)
        for ln in text.splitlines():
            self.assertTrue(ln.startswith("entry-"))

    def test_oversized_single_line_truncated(self):
        ring = gg.RingLog(self.p, max_bytes=64)
        ring.append("x" * 1000)
        self.assertLessEqual(ring.size(), 64)

    def test_control_characters_cannot_forge_lines(self):
        ring = gg.RingLog(self.p, max_bytes=4096)
        ring.append("user=evil\n1700000000 BAN 8.8.8.8 forged\x1b[2J")
        self.assertEqual(len(ring.read_text().splitlines()), 1)


class EmitterTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.p = os.path.join(self.d, "block.txt")

    def test_dedupe_and_sort(self):
        em = gg.BlocklistEmitter(self.p)
        self.assertEqual(em.write(["8.8.8.8", "1.1.1.1", "8.8.8.8"]), 2)
        with open(self.p) as fh:
            self.assertEqual([l.strip() for l in fh if not l.startswith("#")],
                             ["1.1.1.1", "8.8.8.8"])

    def test_atomic_no_leftover_tmp(self):
        em = gg.BlocklistEmitter(self.p)
        em.write(["9.9.9.9"], header="hdr")
        self.assertEqual([f for f in os.listdir(self.d) if f.startswith(".bl-")], [])

    def test_change_detection(self):
        em = gg.BlocklistEmitter(self.p)
        em.write(["9.9.9.9"]); self.assertTrue(em.changed)
        em.write(["9.9.9.9"]); self.assertFalse(em.changed)
        em.write(["9.9.9.8"]); self.assertTrue(em.changed)


# ==========================================================================
# Parsers
# ==========================================================================

class ParserTests(unittest.TestCase):
    def test_decoy(self):
        self.assertEqual(gg.parse_line("1700000000 203.0.113.9", "decoy"),
                         ("203.0.113.9", 3.0, "decoy"))

    def test_suricata_alert_only_and_severity(self):
        a1 = ('{"event_type":"alert","src_ip":"198.51.100.7","proto":"TCP","alert":{"severity":1},'
              '"app_proto":"http","flow":{"pkts_toserver":5,"pkts_toclient":4}}')
        self.assertEqual(gg.parse_line(a1, "suricata"), ("198.51.100.7", 3.0, "suricata"))
        self.assertTrue(gg.parse_event(a1, "suricata").strong)
        a2 = a1.replace('"severity":1', '"severity":2')
        self.assertEqual(gg.parse_line(a2, "suricata")[1], 2.0)
        self.assertIsNone(gg.parse_line('{"event_type":"flow","src_ip":"198.51.100.7"}', "suricata"))

    def test_suricata_forged_syn_alert_is_weak(self):
        # AUDIT B2: an alert on a lone (forgeable) SYN must not be strong evidence.
        for flow in ('', ',"flow":{"pkts_toserver":1,"pkts_toclient":0}',
                     ',"flow":{"pkts_toserver":1,"pkts_toclient":1}'):
            ev = gg.parse_event('{"event_type":"alert","src_ip":"45.90.0.1","proto":"TCP",'
                                '"alert":{"severity":2}%s}' % flow, "suricata")
            self.assertFalse(ev.strong, flow)
            self.assertEqual(ev.weight, 1.0)

    def test_forged_alerts_never_ban_the_victim(self):
        col = make_col(tempfile.mkdtemp())
        for i in range(20):
            col.ingest('{"event_type":"alert","src_ip":"73.9.9.9","proto":"TCP",'
                       '"alert":{"severity":1}}', "suricata", now=i)
        self.assertFalse(col.table.is_active("73.9.9.9", 30))

    def test_suricata_strong_needs_app_layer(self):
        # RE-AUDIT 5: counters alone are not enough; app_proto proves reassembly.
        no_app = ('{"event_type":"alert","src_ip":"45.97.0.1","proto":"TCP","alert":{"severity":1},'
                  '"flow":{"pkts_toserver":3,"pkts_toclient":1}}')
        self.assertFalse(gg.parse_event(no_app, "suricata").strong)
        with_app = no_app.replace('"proto":"TCP"', '"proto":"TCP","app_proto":"http"').replace(
            '"pkts_toclient":1', '"pkts_toclient":2')
        self.assertTrue(gg.parse_event(with_app, "suricata").strong)

    def test_suricata_reply_traffic_never_bans_the_server(self):
        base = ('{"event_type":"alert","src_ip":"45.91.0.1","proto":"TCP","alert":{"severity":1},'
                '"flow":{"pkts_toserver":9,"pkts_toclient":9%s}%s}')
        self.assertIsNone(gg.parse_event(base % (',"src_ip":"10.0.0.5"', ''), "suricata"))
        self.assertIsNone(gg.parse_event(base % ('', ',"direction":"to_client"'), "suricata"))

    def test_suricata_udp_is_weak_and_capped(self):
        ev = gg.parse_event('{"event_type":"alert","src_ip":"198.51.100.7","proto":"UDP",'
                            '"alert":{"severity":1}}', "suricata")
        self.assertFalse(ev.strong)
        self.assertEqual(ev.weight, 1.0)

    def test_filterlog_rfc5424_v4_block(self):
        ev = gg.parse_event(fl4("45.6.6.6", dport=22), "firewall")
        self.assertEqual((ev.ip, ev.dst, ev.dport, ev.strong), ("45.6.6.6", "203.0.113.1", 22, False))

    def test_filterlog_bsd_format(self):
        line = ("Dec 20 10:00:00 fw filterlog[4242]: 5,,,abc,igb0,match,block,in,4,0x0,,52,"
                "3711,0,DF,6,tcp,60,45.6.6.7,203.0.113.1,51000,3389,0,S,1,,64240,,mss")
        self.assertEqual(gg.parse_event(line, "firewall").dport, 3389)

    def test_filterlog_v6(self):
        ev = gg.parse_event(fl6("2a01:4f8:1:2::99"), "firewall")
        self.assertEqual((ev.ip, ev.dport), ("2a01:4f8:1:2::99", 443))

    def test_filterlog_pass_and_outbound_ignored(self):
        self.assertIsNone(gg.parse_event(fl4("98.137.11.163", action="pass"), "firewall"))
        self.assertIsNone(gg.parse_event(fl4("98.137.11.163", direction="out"), "firewall"))

    def test_legacy_pf_text(self):
        self.assertEqual(gg.parse_line("block in on igb0 proto tcp from 45.1.1.1 to 10.0.0.1",
                                       "firewall")[0], "45.1.1.1")

    def test_sshd_variants(self):
        self.assertEqual(gg.parse_event(ssh_fail("45.3.3.3", "admin"), "auth").user, "admin")
        ev = gg.parse_event("sshd[1]: Invalid user oracle from 45.3.3.4 port 1 [preauth]", "auth")
        self.assertEqual((ev.ip, ev.user), ("45.3.3.4", "oracle"))

    def test_sshd_username_injection_cannot_frame(self):
        line = ("sshd[1]: Failed password for invalid user x from 8.8.8.8 port 1 "
                "from 45.5.5.5 port 2 ssh2")
        self.assertEqual(gg.parse_event(line, "auth").ip, "45.5.5.5")

    def test_gui_and_pam(self):
        g = gg.parse_event("audit: Web GUI authentication error for user 'root' from: 45.7.7.7", "auth")
        self.assertEqual((g.ip, g.user), ("45.7.7.7", "root"))
        p = gg.parse_event("sshd[1]: pam: authentication failure; logname= uid=0 euid=0 tty=ssh "
                           "ruser= rhost=45.7.7.8  user=bob", "auth")
        self.assertEqual((p.ip, p.user), ("45.7.7.8", "bob"))

    def test_http_padding_cannot_blind_the_source(self):
        # RE-AUDIT 1: oversized username / escaped-byte path must still parse.
        long_user = '45.96.0.1 - %s [20/Dec/2026:10:00:00 +0000] "GET /.env HTTP/1.1" 404 0 "-" "x"' % ("u" * 400)
        padded = ('45.96.0.2 - - [20/Dec/2026:10:00:00 +0000] "GET /%s HTTP/1.1" 401 0 "-" "x"'
                  % ("\\xFF" * 2200))
        for line, ip, st in ((long_user, "45.96.0.1", 404), (padded, "45.96.0.2", 401)):
            ev = gg.parse_event(line, "http")
            self.assertEqual((ev.ip, ev.status), (ip, st))

    def test_haproxy_httplog_syslog_wrapped(self):
        l5424 = ('<134>1 2026-12-20T10:00:00+00:00 fw haproxy 4242 - [meta sequenceId="3"] '
                 '45.4.4.4:51234 [20/Dec/2026:10:00:00.123] fe_https~ be_web/srv1 0/0/1/2/3 404 '
                 '512 - - ---- 1/1/0/0/0 0/0 "GET /.env HTTP/1.1"')
        ev = gg.parse_event(l5424, "http")
        self.assertEqual((ev.ip, ev.status, ev.tool_ua), ("45.4.4.4", 404, False))
        bsd = ('Dec 20 10:00:00 fw haproxy[1]: 2a01:4f8::7:40236 [20/Dec/2026:10:00:00.1] fe '
               'be/s 0/0/0/0/0 401 12 - - ---- 1/1/0/0/0 0/0 {Go-http-client/1.1} "POST /x HTTP/1.1"')
        ev = gg.parse_event(bsd, "http")
        self.assertEqual((ev.ip, ev.status, ev.tool_ua), ("2a01:4f8::7", 401, True))
        nginx = ('<134>1 2026-12-20T10:00:00 fw nginx 1 - - 45.4.4.5 - - [20/Dec/2026:10:00:00 '
                 '+0000] "GET / HTTP/1.1" 403 1 "-" "nuclei"')
        self.assertEqual(gg.parse_event(nginx, "http").ip, "45.4.4.5")

    def test_http_combined_and_caddy_json(self):
        ev = gg.parse_event(http("45.8.8.8", 401, ua="Go-http-client/1.1"), "http")
        self.assertEqual((ev.ip, ev.weight, ev.tool_ua), ("45.8.8.8", 1.0, True))
        ok = gg.parse_event(http("45.8.8.9", 200), "http")
        self.assertEqual((ok.weight, ok.tool_ua), (0.0, False))
        framed = ('198.51.7.7 - a 1.1.1.1 - b [20/Dec/2026:10:00:00 +0000] "GET /admin HTTP/1.1" '
                  '401 9 "-" "x"')
        ev = gg.parse_event(framed, "http")                 # AUDIT B1
        self.assertEqual(ev.ip, "198.51.7.7")               # the real peer, never 1.1.1.1
        caddy = json.dumps({"request": {"remote_ip": "45.8.8.10",
                                        "headers": {"User-Agent": ["sqlmap/1.8"]}}, "status": 403})
        ev = gg.parse_event(caddy, "http")
        self.assertEqual((ev.ip, ev.tool_ua, ev.weight), ("45.8.8.10", True, 1.0))

    def test_malformed_and_hostile_lines_ignored(self):
        for line, src in (("", "decoy"), ("garbage with no ip", "firewall"),
                          ("{bad json", "suricata"), ("[" * 100000, "suricata"),
                          ("{" + '"a":' * 50000, "http"), ("x" * 100000, "auth"),
                          ("\x00\xff" * 1000, "http")):
            self.assertIsNone(gg.parse_line(line, src), (src, line[:20]))
        self.assertIsNone(gg.parse_line("1.2.3.4", "no-such-source"))

    def test_no_catastrophic_backtracking(self):
        import time
        n = gg.MAX_LINE_BYTES
        hostile = [("Failed password for " + " from 1.1.1.1 port 1 x" * 2000)[:n],
                   ("block in from " * 2000)[:n],
                   ("block in on x from 1.1.1.1 to " * 600)[:n],
                   ("Authentication error for user 'a'" + " from: 1.1.1.1 x" * 2000)[:n],
                   ("authentication failure; " + "rhost=1.1.1.1x " * 2000)[:n],
                   ('1.1.1.1 - - [x] "' + "A" * n)[:n],
                   ("1.1.1.1:1 [x] a b 1/1/1/1/1 " * 600)[:n],
                   ('1.1.1.1 - - [x] "' * 900)[:n],
                   ("1.1.1.1:1 [x] a b 1/1/1/1/1 200 {" + "x" * n)[:n],
                   ("Authentication failure for '" * 1000)[:n],          # AUDIT S8
                   ("Failed password for " * 1000)[:n],
                   ("authentication failure; " * 1000)[:n],
                   ('1.1.1.1 - ' + "a " * n)[:n]]
        for line in hostile:
            for src in gg.DEFAULT_PARSERS:
                t = time.perf_counter()
                gg.parse_event(line, src)
                self.assertLess(time.perf_counter() - t, 0.02, (src, line[:30]))

    def test_deeply_nested_json_does_not_crash(self):
        deep = '{"event_type":"alert","x":' + "[" * 200000 + "]" * 200000 + "}"
        self.assertIsNone(gg.parse_event(deep, "suricata"))


# ==========================================================================
# Fail-closed address safety
# ==========================================================================

class AddressSafetyTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()

    def test_non_global_never_banned(self):
        col = make_col(self.d)
        for ip in ("192.168.1.50", "::ffff:10.0.0.5", "100.64.1.1", "192.0.2.10",
                   "198.18.0.1", "224.0.0.1", "0.0.0.1", "fe80::1", "2001:db8::5"):
            self.assertFalse(col.ingest("0 %s" % ip, "decoy", now=0), ip)
        self.assertEqual(col.flush(now=1), 0)

    def test_admin_cidr_never_banned_even_by_prefix(self):
        col = make_col(self.d, wl=["45.9.9.77/32"])
        for i in range(1, 30):
            col.ingest("0 45.9.9.%d" % i, "decoy", now=0)
        col.flush(now=1)
        self.assertNotIn("45.9.9.0/24", blocklist(col))
        self.assertTrue(any("overlaps protected space" in l for l in col.ring.read_text().splitlines()))

    def test_bad_state_rows_do_not_sink_good_rows(self):
        t = gg.BanTable()
        t.load_dict({"45.1.1.1": {"offenses": float("inf"), "expires_at": 1e9},
                     "45.1.1.2": {"weight": "x", "expires_at": 1e9},
                     "45.1.1.3": {"expires_at": 1e9, "last_seen": 5}}, now=1)
        self.assertEqual(sorted(t.snapshot()), ["45.1.1.3"])

    def test_tampered_state_file_cannot_inject(self):
        col = make_col(self.d)
        bad = {"10.0.0.1": {"expires_at": 9e12, "last_seen": 0},
               "junk": {"expires_at": 9e12}, "8.8.8.8": {"expires_at": "nan"},
               "45.1.1.1": {"expires_at": 9e18, "last_seen": 0}}
        col.table.load_dict(bad, now=0,
                            key_filter=lambda k: gg._key_is_bannable(k, col.whitelist))
        self.assertEqual(list(col.table.snapshot()), ["45.1.1.1"])
        self.assertLessEqual(col.table.snapshot()["45.1.1.1"].expires_at, col.table.max_horizon)


# ==========================================================================
# Detection: ARTEX behaviours
# ==========================================================================

class DetectionTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()

    def test_recidivism_escalates_after_expiry(self):
        col = make_col(self.d)
        t, lengths = 0.0, []
        for _ in range(4):
            col.ingest("%d 45.1.1.1" % t, "decoy", now=t)
            rec = col.table.snapshot()["45.1.1.1"]
            lengths.append(int(rec.expires_at - t))
            t = rec.expires_at + 60
            col.flush(now=t)
        self.assertEqual(lengths, [900, 3600, 21600, 86400])

    def test_replayed_old_lines_are_ignored(self):
        # AUDIT B3: lines whose own timestamp is older than the window do not score.
        col = make_col(self.d)
        now = 1797800000.0
        old = now - 7200
        for i in range(5):
            self.assertFalse(col.ingest("%d 45.92.0.1" % (old + i), "decoy", now=now))
        self.assertEqual(col.stale, 5)
        self.assertTrue(col.ingest("%d 45.92.0.1" % now, "decoy", now=now))

    def test_weak_evidence_cannot_be_topped_up_to_strong(self):
        # AUDIT S4: one real 404 + forged packets must stay a weak (short) ban.
        col = make_col(self.d)
        for h in range(1, 6):
            ip = "45.93.0.%d" % h
            col.ingest(http(ip, 404, "/x"), "http", now=h)
            for port in range(1, 14):
                col.ingest(fl4(ip, dport=port), "firewall", now=h)
        self.assertEqual(col.prefix_bans, 0)
        for k, r in col.table.snapshot().items():
            self.assertLessEqual(r.expires_at - r.first_seen, col.policy.weak_max_ban, k)

    def test_spray_lockdown_bans_first_failure_during_active_spray(self):
        # Default: low-and-slow sprayers try each address once.
        col = make_col(self.d)
        for i in range(1, 6):
            col.ingest(ssh_fail("45.102.%d.1" % i, "ceo"), "auth", now=i * 600)
        self.assertTrue(col.ingest(ssh_fail("45.102.9.1", "ceo"), "auth", now=6000))
        rec = col.table.snapshot()["45.102.9.1"]
        self.assertEqual(rec.expires_at - 6000, 900)          # shortest tier

    def test_spray_victim_typo_not_banned_and_unban_sticks(self):
        # AUDIT S9 (with spray_lockdown off)
        col = make_col(self.d, policy=gg.Policy(spray_lockdown=False))
        for i in range(1, 7):
            col.ingest(ssh_fail("45.94.%d.1" % i, "jsmith"), "auth", now=i)
        self.assertFalse(col.ingest(ssh_fail("73.1.2.3", "jsmith"), "auth", now=10))
        self.assertTrue(col.ingest(ssh_fail("73.1.2.3", "jsmith"), "auth", now=11))
        col.unban("45.94.1.1", now=12)
        col.ingest(ssh_fail("45.94.9.9", "jsmith"), "auth", now=13)
        self.assertFalse(col.table.is_active("45.94.1.1", 14))

    def test_spray_no_retroactive_bans_after_detection(self):
        # With spray_lockdown off: once detected, a later single failure is not
        # banned, and needs a 2nd failure.
        col = make_col(self.d, policy=gg.Policy(spray_lockdown=False))
        for i in range(1, 6):
            col.ingest(ssh_fail("45.98.%d.1" % i, "ceo"), "auth", now=i)   # detection at #5
        col.ingest(ssh_fail("73.2.2.2", "ceo"), "auth", now=20)            # real user's typo
        col.ingest(ssh_fail("45.98.9.1", "ceo"), "auth", now=21)            # attacker, 1st try
        self.assertFalse(col.table.is_active("73.2.2.2", 30))
        self.assertTrue(col.ingest(ssh_fail("45.98.9.1", "ceo"), "auth", now=22))  # 2nd try

    def test_r3_lockdown_bans_never_escalate(self):
        # RE-AUDIT 3 #1: a public box with constant noise on "root" and an
        # admin who mistypes once a day: every lockdown ban stays 15 minutes.
        col = make_col(self.d)
        day = 86400
        for d in range(6):
            base = d * day
            for i in range(24):                      # 24 noise sources / hour
                col.ingest(ssh_fail("45.110.%d.%d" % (d, i + 1), "root"), "auth",
                           now=base + i * 150)
            col.ingest(ssh_fail("73.5.5.5", "root"), "auth", now=base + 3700)
            rec = col.table.snapshot()["73.5.5.5"]
            self.assertLessEqual(rec.expires_at - (base + 3700), 900)
            self.assertLessEqual(rec.offenses, 1)

    def test_r3_lockdown_ends_when_spray_dies_down(self):
        col = make_col(self.d)
        for i in range(1, 6):
            col.ingest(ssh_fail("45.111.%d.1" % i, "ceo"), "auth", now=i)
        # one failure an hour must not keep the lockdown alive
        for h in range(1, 4):
            col.ingest(ssh_fail("45.112.%d.1" % h, "ceo"), "auth", now=h * 3500)
        self.assertFalse(col.ingest(ssh_fail("73.6.6.6", "ceo"), "auth", now=4 * 3500 + 1))

    def test_r3_breaker_override_has_a_budget(self):
        # RE-AUDIT 3 #2: forged sustained scans cannot ban addresses en masse.
        def run(override_max):
            pol = gg.Policy(breaker_max_weak_bans=5, breaker_override_max=override_max)
            col = make_col(tempfile.mkdtemp(dir=self.d), policy=pol)
            victims = ["45.114.%d.1" % v for v in range(1, 60)]
            for w in range(4):
                for v in victims:
                    for port in range(1, 14):
                        col.ingest(fl4(v, dport=w * 100 + port), "firewall",
                                   now=w * 61 + port * 0.01)
            return sum(1 for v in victims if col.table.is_active(v, 250)), col
        limited, col = run(3)
        unlimited, _ = run(10_000)
        # each 60 s window: at most breaker_max_weak_bans + breaker_override_max
        self.assertLessEqual(limited, 4 * (5 + 3))
        self.assertGreater(unlimited, limited)
        self.assertGreater(col.breaker_trips, 0)

    def test_r3_apache_escaped_quote_cannot_steer_status(self):
        # RE-AUDIT 3 #3: the fallback parser must skip an escaped quote.
        user = "x" * 300 + '\\" 200 '
        line = '45.33.4.4 - %s [20/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 401 5 "-" "-"' % user
        ev = gg.parse_event(line, "http")
        self.assertIsNotNone(ev)
        self.assertEqual(ev.status, 401)
        self.assertEqual(ev.weight, 1.0)

    def test_r4_apache_padding_cannot_blind_fallback(self):
        user = "x" * 300 + '\\" 200 ' * 70
        line = '45.33.4.5 - %s [20/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 401 5 "-" "curl/8"' % user
        ev = gg.parse_event(line, "http")
        self.assertIsNotNone(ev)
        self.assertEqual((ev.ip, ev.status, ev.weight), ("45.33.4.5", 401, 1.0))

    def test_r4_browser_requests_cannot_frame_visitors(self):
        # RE-AUDIT 4 #1: <img> tags on a hostile page make readers' browsers hit
        # 403 pages. At most a 15-minute ban, never escalating, never a prefix.
        col = make_col(self.d)
        chrome = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0"
        for day in range(4):
            for h in range(7, 11):
                ip = "81.2.69.%d" % h
                for i in range(12):
                    col.ingest(http(ip, 403, "/admin/", chrome), "http", now=day * 86400 + i)
        snap = col.table.snapshot()
        self.assertNotIn("81.2.69.0/24", snap)
        for h in range(7, 11):
            rec = snap.get("81.2.69.%d" % h)
            if rec is not None:
                self.assertLessEqual(rec.offenses, 1)
                self.assertLessEqual(rec.expires_at - (3 * 86400 + 11), 900)
        # three 403s from a browser are not enough on their own
        col2 = make_col(tempfile.mkdtemp(dir=self.d))
        for i in range(3):
            col2.ingest(http("81.2.70.1", 403, "/admin/", chrome), "http", now=i)
        self.assertFalse(col2.table.is_active("81.2.70.1", 5))

    def test_r5_web_attacker_posing_as_browser_escalates(self):
        # RE-AUDIT 5 #1: POST /login -> 401 every 5 s with a Chrome UA, whenever
        # not banned. Capped at first, then escalates (8th within 24 h).
        col = make_col(self.d)
        chrome = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0"
        t, tries = 0.0, 0
        while t < 86400:
            if not col.table.is_active("45.130.0.1", t):
                col.ingest(http("45.130.0.1", 401, "/login", chrome), "http", now=t)
                tries += 1
            t += 5
        rec = col.table.snapshot()["45.130.0.1"]
        self.assertEqual(rec.offenses, 0)    # browser-only bans never raise the offence count
        self.assertLess(tries, 250)          # ~180 a day; was ~560 before the repeat rule

    def test_r6_open_hostile_tab_never_prefix_or_long_ban(self):
        # RE-AUDIT 6: a hostile page left open reloads 20 x 403 every 16 min
        # in 4 visitors' tabs (one /24) for 24 h.
        col = make_col(self.d)
        chrome = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0"
        worst = 0.0
        for k in range(90):
            t = k * 960.0
            for h in range(7, 11):
                ip = "81.2.69.%d" % h
                for i in range(20):
                    col.ingest(http(ip, 403, "/img/%d" % i, chrome), "http", now=t + i * 0.05)
                rec = col.table.snapshot().get(ip)
                if rec is not None and rec.expires_at > t:
                    worst = max(worst, rec.expires_at - t)
            self.assertNotIn("81.2.69.0/24", col.table.snapshot())
        self.assertLessEqual(worst, 3600 + 2)

    def test_r7_browser_noise_cannot_launder_login_guessing(self):
        # RE-AUDIT 7 #1: 2 SSH guesses + 4 browser 403s per round, 24 h.
        col = make_col(self.d)
        chrome = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0"
        ip, t, guesses, longest = "45.140.0.1", 0.0, 0, 0.0
        while t < 86400:
            if not col.table.is_active(ip, t):
                for _ in range(2):
                    col.ingest(ssh_fail(ip, "root"), "auth", now=t)
                    guesses += 1
                for i in range(4):
                    col.ingest(http(ip, 403, "/x%d" % i, chrome), "http", now=t + 0.1)
                rec = col.table.snapshot().get(ip)
                if rec is not None:
                    longest = max(longest, rec.expires_at - t)
            t += 30
        self.assertGreaterEqual(longest, 86400)     # climbs the normal ladder
        self.assertLessEqual(guesses, 20)

    def test_r7_framing_never_lengthens_a_later_real_ban(self):
        # RE-AUDIT 7 #2: 24 h hostile tab, then 3 SSH typos -> first-tier ban.
        col = make_col(self.d)
        chrome = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0"
        for k in range(90):
            for i in range(20):
                col.ingest(http("81.3.1.7", 403, "/i%d" % i, chrome), "http", now=k * 960 + i * 0.05)
        t = 90 * 960 + 7200
        for i in range(3):
            col.ingest(ssh_fail("81.3.1.7", "alice"), "auth", now=t + i)
        rec = col.table.snapshot()["81.3.1.7"]
        self.assertLessEqual(rec.expires_at - (t + 2), 900 + 2)

    def test_r7_ipv6_browser_rotation_gets_capped_48_ban(self):
        # RE-AUDIT 7 #3: many /64s in one /48 with browser-only evidence.
        col = make_col(self.d)
        chrome = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0"
        for n in range(40):
            ip = "2a0e:1234:5678:%x::1" % (n + 1)
            for i in range(6):
                col.ingest(http(ip, 403, "/login", chrome), "http", now=n * 10 + i)
        rec = col.table.snapshot().get("2a0e:1234:5678::/48")
        self.assertIsNotNone(rec)
        self.assertLessEqual(rec.expires_at - 400, 3600)
        self.assertEqual(rec.offenses, 0)

    def test_r7_policy_rejects_nonsense(self):
        for bad in ({"ban_threshold": float("nan")}, {"ban_threshold": float("inf")},
                    {"fanout_bonus": -50}, {"tool_ua_weight": float("nan")},
                    {"http_rate_threshold": 10 ** 9}, {"max_tracked": 10 ** 9},
                    {"lockdown_repeat_window": 1e300}, {"score_window": True},
                    {"score_window": 600.5}, {"asn_watch": [0]}):
            with self.assertRaises(ValueError, msg=str(bad)):
                gg.Policy.from_dict(bad)
        gg.Policy.from_dict({"ban_threshold": 4, "score_window": 900})

    def test_report_shares_only_high_confidence(self):
        col = make_col(self.d)
        for r0 in (0, 1000, 4700, 26500):      # a guesser banned 4 times in a day
            for i in range(3):
                col.ingest(ssh_fail("45.150.0.1", ("root", "admin", "ubuntu")[i]), "auth",
                           now=5 + r0 + i)
        chrome = "Mozilla/5.0 Chrome/131"
        for i in range(8):
            col.ingest(http("73.9.9.9", 403, "/a", chrome), "http", now=50 + i)
        for port in range(1, 14):
            col.ingest(fl4("45.151.0.1", dport=port), "firewall", now=60 + port * 0.1)
        with open(os.path.join(self.d, "r.log")) as fh:
            rep = gg.build_report(fh, now=200)
        byip = {a["address"]: a for a in rep["attackers"]}
        self.assertTrue(byip["45.150.0.1"]["high_confidence"])
        self.assertFalse(byip["73.9.9.9"]["high_confidence"])
        self.assertFalse(byip["45.151.0.1"]["high_confidence"])     # spoofable
        for fmt in ("abuseipdb", "crowdsec", "list"):
            out = gg.format_report(rep, fmt)
            self.assertIn("45.150.0.1", out)
            self.assertNotIn("73.9.9.9", out)
            self.assertNotIn("45.151.0.1", out)
        self.assertIn("IP,Categories,ReportDate,Comment", gg.format_report(rep, "abuseipdb"))
        self.assertIn("duration,reason,scope,type,value", gg.format_report(rep, "crowdsec"))
        json.loads(gg.format_report(rep, "json"))
        self.assertIn("attacker report", gg.format_report(rep, "text"))

    def test_r8_one_guess_plus_browser_noise_still_escalates(self):
        col = make_col(self.d)
        chrome = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0"
        ip, t, guesses, longest = "45.141.0.1", 0.0, 0, 0.0
        while t < 86400:
            if not col.table.is_active(ip, t):
                col.ingest(ssh_fail(ip, "root"), "auth", now=t)
                guesses += 1
                for i in range(6):
                    col.ingest(http(ip, 403, "/x%d" % i, chrome), "http", now=t + 0.1)
                rec = col.table.snapshot().get(ip)
                if rec is not None:
                    longest = max(longest, rec.expires_at - t)
            t += 30
        self.assertGreaterEqual(longest, 86400)
        self.assertLessEqual(guesses, 12)

    def test_r8_report_never_shares_innocents(self):
        col = make_col(self.d)
        chrome = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0"
        # (1) employee: 2 typos + a hostile page in a tab
        col.ingest(ssh_fail("73.1.1.1", "alice"), "auth", now=1)
        col.ingest(ssh_fail("73.1.1.1", "alice"), "auth", now=2)
        for i in range(4):
            col.ingest(http("73.1.1.1", 403, "/a%d" % i, chrome), "http", now=3 + i)
        # (2) third-party URL fetcher pointed at honey paths, again and again
        for k in range(4):
            for path in ("/.env", "/.git/config"):
                col.ingest(http("52.9.9.9", 404, path, "Go-http-client/1.1"), "http",
                           now=100 + k * 4000)
        # (3) a real-looking ban the admin then unbans
        col.ingest("10 98.2.2.2", "decoy", now=200)
        col.unban("98.2.2.2", now=300)
        # (5) a link scanner steered into one decoy touch, and another into an
        #     exploit-shaped URL (real sessions, attacker's intent)
        col.ingest("500 40.94.1.10", "decoy", now=500)
        col.ingest(json.dumps({"event_type": "alert", "src_ip": "40.94.1.11", "dest_ip": "203.0.113.1",
                               "proto": "TCP", "app_proto": "http",
                               "flow": {"src_ip": "40.94.1.11", "pkts_toserver": 6, "pkts_toclient": 5},
                               "alert": {"severity": 1, "signature_id": 2}}), "suricata", now=510)
        # (6) office NAT: one employee's typo during a live spray, another
        #     clicks a phishing link to the decoy, a third guesses twice
        for i in range(1, 6):
            col.ingest(ssh_fail("45.171.%d.1" % i, "jsmith"), "auth", now=600 + i)
        col.ingest(ssh_fail("81.2.70.5", "jsmith"), "auth", now=610)
        col.ingest(ssh_fail("81.2.70.5", "bob"), "auth", now=2000)
        col.ingest(ssh_fail("81.2.70.5", "bob"), "auth", now=2001)
        col.ingest("2002 81.2.70.5", "decoy", now=2002)
        # (7) a user who locks themselves out on 3 separate weeks
        for w in range(3):
            for i in range(3):
                col.ingest(ssh_fail("73.5.5.5", "carol"), "auth", now=3000 + w * 7 * 86400 + i)
        # control: an SSH guesser banned 4 times within a day IS shared
        for r0 in (0, 1000, 4700, 26500):
            for i in range(3):
                col.ingest(ssh_fail("45.170.0.1", ("root", "admin", "oracle")[i]), "auth",
                           now=400 + r0 + i)
        # (8) a SaaS SSH/SFTP connector steered into "testing" root@your-box once
        #     an hour while root is under constant spray lockdown
        for h in range(8):
            base = 50 * 86400 + h * 3600
            for i in range(6):
                col.ingest(ssh_fail("45.172.%d.%d" % (h, i + 1), "root"), "auth", now=base + i * 60)
            col.ingest(ssh_fail("34.120.5.5", "root"), "auth", now=base + 400)
        with open(os.path.join(self.d, "r.log")) as fh:
            lines = fh.readlines()
        rep = gg.build_report(lines, now=60 * 86400)
        shared = gg.format_report(rep, "list").split()
        self.assertEqual(shared, ["45.170.0.1"])
        # (4) whitelisted after the fact
        wl = gg.Whitelist(extra_cidrs=["45.170.0.0/24"])
        rep2 = gg.build_report(lines, now=60 * 86400,
                               exclude=lambda k: not gg._key_is_bannable(k, wl))
        self.assertEqual(gg.format_report(rep2, "list").split(), [])

    def test_report_flags_artex_style(self):
        lines = ["1000 BAN 45.160.0.9 reason=decoy score=3.0 off=1 exp=1900 ev=solid vec=decoy",
                 "2000 BAN 45.160.0.9 reason=authfail score=3.0 off=2 exp=5600 ev=solid vec=authfail",
                 "9000 BAN 45.160.0.9 reason=suricata score=3.0 off=3 exp=31000 ev=solid vec=suricata",
                 "9100 BAN 45.161.0.1 reason=authfail score=3.0 off=1 exp=10000 ev=solid vec=authfail",
                 "garbage line", "9200 ALERT something"]
        rep = gg.build_report(lines, now=10000)
        byip = {a["address"]: a for a in rep["attackers"]}
        self.assertTrue(byip["45.160.0.9"]["artex_style"])
        self.assertFalse(byip["45.161.0.1"]["artex_style"])
        self.assertEqual(rep["alerts"], 1)

    def test_r4_repeat_sprayer_escalates(self):
        # RE-AUDIT 4 #2: a source that keeps failing attacked usernames escalates.
        col = make_col(self.d)
        for i in range(1, 6):
            col.ingest(ssh_fail("45.120.%d.1" % i, "ceo"), "auth", now=i)
        t = 10.0
        for k in range(6):
            col.ingest(ssh_fail("45.121.0.9", "ceo"), "auth", now=t)
            for j in range(5):            # keep the spray live
                col.ingest(ssh_fail("45.122.%d.%d" % (k, j + 1), "ceo"), "auth", now=t + 1 + j)
            t += 1200
        rec = col.table.snapshot()["45.121.0.9"]
        self.assertGreaterEqual(rec.offenses, 2)

    def test_r3_suricata_failed_app_proto_is_weak(self):
        ev = gg.parse_event(json.dumps({
            "event_type": "alert", "src_ip": "45.115.1.1", "dest_ip": "203.0.113.1",
            "proto": "TCP", "app_proto": "failed",
            "flow": {"src_ip": "45.115.1.1", "pkts_toserver": 9, "pkts_toclient": 9},
            "alert": {"severity": 1, "signature_id": 1}}), "suricata")
        self.assertFalse(ev.strong)

    def test_r3_honey_paths(self):
        col = make_col(self.d)
        for i, path in enumerate(("/.env", "/.git/config")):
            col.ingest(http("45.116.1.1", 404, path, "python-requests/2.32"), "http", now=i)
        self.assertTrue(col.table.is_active("45.116.1.1", 5))     # 2 x 1.5 + UA hint
        # a browser lured into requesting them is treated like ordinary 404s
        for i, path in enumerate(("/.env", "/.git/config", "/backup.zip", "/.aws/credentials")):
            col.ingest(http("73.7.7.7", 404, path, "Mozilla/5.0 Chrome/131"), "http", now=i)
        self.assertFalse(col.table.is_active("73.7.7.7", 5))
        self.assertFalse(gg.honey_path("/repo.git/info/refs"))
        self.assertFalse(gg.honey_path("/search?q=.env"))

    def test_breaker_override_for_sustained_scanner(self):
        # RE-AUDIT 2: a spoof flood holding the breaker open cannot shield a
        # source that keeps scanning across several windows.
        col = make_col(self.d, policy=gg.Policy(breaker_max_weak_bans=5))
        t = 0.0
        for h in range(1, 40):                               # flood fills the breaker
            for port in range(1, 14):
                col.ingest(fl4("45.99.%d.1" % h, dport=port), "firewall", now=t)
        banned = False
        for w in range(4):                                   # real scanner, 4 windows
            for port in range(1, 14):
                banned |= col.ingest(fl4("45.100.0.1", dport=w * 100 + port), "firewall",
                                     now=t + w * 61 + port * 0.1)
        self.assertTrue(banned)
        rec = col.table.snapshot()["45.100.0.1"]
        self.assertLessEqual(rec.expires_at - rec.first_seen, col.policy.weak_max_ban)

    def test_forged_scan_never_bans_whitelisted(self):
        col = make_col(self.d, wl=["9.9.9.9/32"])
        for port in range(1, 60):
            col.ingest(fl4("9.9.9.9", dport=port, proto="udp"), "firewall", now=port * 0.1)
        self.assertEqual(col.flush(now=10), 0)

    def test_unban_cidr_lifts_contained_bans(self):
        col = make_col(self.d)
        col.ingest("0 45.101.0.1", "decoy", now=0)
        col.ingest("0 45.101.0.2", "decoy", now=0)
        self.assertEqual(sorted(col.unban("45.101.0.0/24", now=1)), ["45.101.0.1", "45.101.0.2"])

    def test_nat64_embedded_private_is_protected(self):
        col = make_col(self.d)
        self.assertFalse(col.ingest("0 64:ff9b::10.0.0.5", "decoy", now=0))
        self.assertTrue(col.ingest("0 64:ff9b::2d5f:0101", "decoy", now=0))
        self.assertTrue(col.table.is_active("45.95.1.1", 1))

    def test_single_spoofable_packet_never_bans(self):
        col = make_col(self.d)
        self.assertFalse(col.ingest(fl4("8.8.8.8", proto="udp", dport=53), "firewall", now=0))
        self.assertEqual(col.flush(now=1), 0)

    def test_fanout_scan_bans_but_short(self):
        col = make_col(self.d)
        for port in range(1, 30):
            col.ingest(fl4("45.10.10.10", dport=port), "firewall", now=port * 0.5)
        rec = col.table.snapshot()["45.10.10.10"]
        self.assertTrue(col.table.is_active("45.10.10.10", 20))
        self.assertLessEqual(rec.expires_at - 15, col.policy.weak_max_ban)

    def test_auth_burst_bans_on_third_failure(self):
        col = make_col(self.d)
        self.assertFalse(col.ingest(ssh_fail("45.11.11.11"), "auth", now=0))
        self.assertFalse(col.ingest(ssh_fail("45.11.11.11"), "auth", now=1))
        self.assertTrue(col.ingest(ssh_fail("45.11.11.11"), "auth", now=2))

    def test_username_spray_from_one_source(self):
        # Threshold 5: three failures alone (score 3) are not enough; three
        # DIFFERENT usernames add the spray bonus (+3) and cross it.
        col = make_col(self.d, policy=gg.Policy(ban_threshold=5))
        for i in range(3):
            col.ingest(ssh_fail("45.12.12.11", "admin"), "auth", now=i)
        self.assertFalse(col.table.is_active("45.12.12.11", 5))
        for i, u in enumerate(("admin", "root", "oracle")):
            col.ingest(ssh_fail("45.12.12.12", u), "auth", now=i)
        self.assertTrue(col.table.is_active("45.12.12.12", 5))

    def test_distributed_spray_bans_all_sources(self):
        col = make_col(self.d)
        ips = ["45.13.%d.1" % i for i in range(1, 7)]     # different /24s
        for i, ip in enumerate(ips):
            col.ingest(ssh_fail(ip, "ceo"), "auth", now=i)
        for ip in ips[:5]:
            self.assertTrue(col.table.is_active(ip, 10), ip)
        self.assertIn("distributed spray", col.ring.read_text())

    def test_http_401_burst_and_enumeration(self):
        col = make_col(self.d)
        for i in range(3):
            col.ingest(http("45.14.14.14", 401, "/api/login", "python-requests/2.32"), "http", now=i)
        self.assertTrue(col.table.is_active("45.14.14.14", 5))
        for i in range(12):
            col.ingest(http("45.14.14.15", 404, "/page%d" % i), "http", now=i)
        self.assertTrue(col.table.is_active("45.14.14.15", 20))

    def test_tool_ua_alone_is_not_enough(self):
        col = make_col(self.d)
        for i in range(50):
            col.ingest(http("45.15.15.15", 200, ua="curl/8.0"), "http", now=i)
        self.assertFalse(col.table.is_active("45.15.15.15", 60))

    def test_request_velocity(self):
        col = make_col(self.d, policy=gg.Policy(http_rate_threshold=100))
        for i in range(150):
            col.ingest(http("45.16.16.16", 200), "http", now=i * 0.1)
        self.assertTrue(col.table.is_active("45.16.16.16", 20))

    def test_normal_browsing_never_banned(self):
        col = make_col(self.d)
        for i in range(400):
            col.ingest(http("45.17.17.%d" % (i % 50 + 1), 200 if i % 20 else 404), "http", now=i)
        self.assertEqual(col.flush(now=500), 0)

    def test_ipv4_rotation_escalates_to_prefix(self):
        col = make_col(self.d)
        for i in range(1, 40):
            col.ingest("0 45.2.2.%d" % i, "decoy", now=i)
        col.flush(now=50)
        self.assertEqual(blocklist(col), ["45.2.2.0/24"])  # members absorbed
        self.assertEqual(col.prefix_bans, 1)

    def test_weak_evidence_never_escalates_prefix(self):
        col = make_col(self.d)
        for h in range(1, 10):
            for port in range(1, 20):
                col.ingest(fl4("45.18.18.%d" % h, dport=port), "firewall", now=h * 100 + port)
        self.assertEqual(col.prefix_bans, 0)

    def test_ipv6_rotation_inside_64_is_one_key(self):
        col = make_col(self.d)
        for i in range(1, 40):
            col.ingest(ssh_fail("2a01:4f8:1:2::%x" % i), "auth", now=i)
        col.flush(now=100)
        self.assertEqual(blocklist(col), ["2a01:4f8:1:2::/64"])

    def test_ipv6_escalates_to_48(self):
        col = make_col(self.d)
        for i in range(1, 8):
            col.ingest("0 2a01:4f8:1:%x::1" % i, "decoy", now=i)
        col.flush(now=20)
        self.assertEqual(blocklist(col), ["2a01:4f8:1::/48"])

    def test_events_from_banned_keys_are_suppressed(self):
        col = make_col(self.d)
        col.ingest("0 45.19.19.19", "decoy", now=0)
        size = col.ring.size()
        for i in range(1000):
            col.ingest(fl4("45.19.19.19", dport=i), "firewall", now=1)
        self.assertEqual(col.suppressed, 1000)
        self.assertEqual(col.ring.size(), size)

    def test_breaker_caps_weak_bans_not_strong(self):
        col = make_col(self.d, policy=gg.Policy(breaker_max_weak_bans=10))
        for h in range(1, 60):
            for port in range(1, 14):
                col.ingest(fl4("45.20.%d.1" % h, dport=port), "firewall", now=1)
        self.assertEqual(col.table.active_count(2), 10)
        self.assertGreater(col.breaker_trips, 0)
        self.assertTrue(col.ingest("0 45.21.0.1", "decoy", now=1))   # strong still bans

    def test_asn_pressure_fast_path(self):
        p = os.path.join(self.d, "asn.tsv")
        with open(p, "w") as fh:
            fh.write("45.22.0.0\t45.22.255.255\t64500\tZZ\tEXAMPLE-AS\n")
        asn = gg.AsnMap.load(p)
        self.assertEqual(asn.lookup("45.22.7.7"), 64500)
        self.assertEqual(asn.lookup("45.23.7.7"), 0)
        col = make_col(self.d, asn=asn, policy=gg.Policy(asn_pressure_hosts=3, prefix_min_hosts=99))
        for i in range(3):
            col.ingest("0 45.22.%d.1" % i, "decoy", now=i)
        # Under ASN pressure, web probing bans on half the evidence...
        for i in range(6):
            col.ingest(http("45.22.200.1", 404, "/x%d" % i, "nuclei/3.3"), "http", now=10 + i)
        self.assertTrue(col.table.is_active("45.22.200.1", 16))
        # A real user there with 2 typos and a few browser 404s is NOT fast-pathed
        col.ingest(ssh_fail("45.22.202.1", "bob"), "auth", now=30)
        col.ingest(ssh_fail("45.22.202.1", "bob"), "auth", now=31)
        for i in range(3):
            col.ingest(http("45.22.202.1", 404, "/p%d" % i), "http", now=32 + i)
        self.assertFalse(col.table.is_active("45.22.202.1", 40))
        # ...but failed logins never use the fast path (real users mistype).
        col.ingest(ssh_fail("45.22.201.1"), "auth", now=20)
        self.assertFalse(col.ingest(ssh_fail("45.22.201.1"), "auth", now=21))

    def test_asn_watch_list(self):
        p = os.path.join(self.d, "asn.tsv")
        with open(p, "w") as fh:
            fh.write("45.24.0.0\t45.24.255.255\t64501\tZZ\tWATCHED\n")
        col = make_col(self.d, asn=gg.AsnMap.load(p), policy=gg.Policy(asn_watch=(64501,)))
        col.ingest(http("45.24.1.1", 401, "/login"), "http", now=0)     # browser UA: 0.5 each
        col.ingest(http("45.24.1.1", 401, "/login"), "http", now=1)
        self.assertFalse(col.table.is_active("45.24.1.1", 2))
        col.ingest(http("45.24.1.2", 401, "/login", "curl/8.9"), "http", now=0)
        self.assertTrue(col.table.is_active("45.24.1.2", 1))      # 1.0 + UA hint >= 3 x 0.5


# ==========================================================================
# Bounds and enforcement
# ==========================================================================

class BoundsTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()

    def test_scoring_state_is_bounded(self):
        col = make_col(self.d, policy=gg.Policy(max_tracked=1000))
        for i in range(20000):
            col.ingest(http("45.%d.%d.%d" % (30 + i // 65025, (i // 255) % 255, i % 255 + 1), 404),
                       "http", now=i * 0.001)
        self.assertLessEqual(col.tracked(), 1000)

    def test_spoof_flood_cannot_evict_real_evidence(self):
        # An attacker with 2 failed logins floods spoofed packets to push its
        # partial score out of memory, then tries a 3rd login. Still banned.
        col = make_col(self.d, policy=gg.Policy(max_tracked=500))
        col.ingest(ssh_fail("45.70.70.70"), "auth", now=0)
        col.ingest(ssh_fail("45.70.70.70"), "auth", now=1)
        for i in range(5000):
            col.ingest(fl4("45.71.%d.%d" % (i // 250, i % 250 + 1), dport=i), "firewall", now=2)
        self.assertTrue(col.ingest(ssh_fail("45.70.70.70"), "auth", now=3))

    def test_ban_table_is_bounded(self):
        t = gg.BanTable(max_rows=500)
        for i in range(5000):
            t.observe("45.40.%d.%d" % (i // 250, i % 250 + 1), now=i)
        self.assertLessEqual(len(t), 500)
        self.assertGreater(t.evicted, 0)

    def test_emit_cap(self):
        col = make_col(self.d, policy=gg.Policy(max_emit=50, prefix_min_hosts=10**6))
        for i in range(200):
            col.ingest("0 45.41.%d.%d" % (i // 200, i % 200 + 1), "decoy", now=0)
        self.assertEqual(col.flush(now=1), 50)


class EnforcerTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()

    def test_rejects_bad_table_and_relative_path(self):
        for bad in ("", "x;rm -rf /", "a b", "A" * 40, "1abc"):
            with self.assertRaises(ValueError):
                gg.PfEnforcer(table=bad, runner=FakeRunner())
        with self.assertRaises(ValueError):
            gg.PfEnforcer(pfctl="pfctl", runner=FakeRunner())

    def test_sync_then_kill_both_directions_no_shell(self):
        r = FakeRunner()
        col = make_col(self.d, enforcer=gg.PfEnforcer(runner=r))
        col.ingest("0 45.50.50.50", "decoy", now=0)
        col.ingest("0 2a01:4f8:9:9::1", "decoy", now=0)
        col.flush(now=1)
        self.assertEqual(r.calls[0], ["/sbin/pfctl", "-q", "-t", "GrowlerGrid_Block",
                                      "-T", "replace", "-f", col.emitter.path])
        self.assertIn(["/sbin/pfctl", "-q", "-k", "45.50.50.50"], r.calls)
        self.assertIn(["/sbin/pfctl", "-q", "-k", "0.0.0.0/0", "-k", "45.50.50.50"], r.calls)
        self.assertIn(["/sbin/pfctl", "-q", "-k", "::/0", "-k", "2a01:4f8:9:9::/64"], r.calls)
        self.assertTrue(all(k.get("shell") is False for k in r.kwargs))

    def test_no_resync_when_unchanged_and_kill_once(self):
        r = FakeRunner()
        col = make_col(self.d, enforcer=gg.PfEnforcer(runner=r))
        col.ingest("0 45.51.51.51", "decoy", now=0)
        col.flush(now=1)
        n = len(r.calls)
        col.flush(now=2)
        self.assertEqual(len(r.calls), n)

    def test_kill_skips_invalid_text(self):
        r = FakeRunner()
        e = gg.PfEnforcer(runner=r)
        self.assertEqual(e.kill(["; reboot", "45.52.52.52", "-k all"]), 1)
        flat = [a for c in r.calls for a in c]
        self.assertNotIn("; reboot", flat)
        self.assertNotIn("-k all", flat)

    def test_sync_failure_is_alerted_not_fatal(self):
        col = make_col(self.d, enforcer=gg.PfEnforcer(runner=FakeRunner(rc=1)))
        col.ingest("0 45.53.53.53", "decoy", now=0)
        col.flush(now=1)
        self.assertIn("pfctl table sync failed", col.ring.read_text())

    def test_failed_sync_is_retried(self):
        # AUDIT S6
        class Flaky(FakeRunner):
            def __call__(self, args, **kw):
                self.calls.append(list(args))
                rc = 1 if len([c for c in self.calls if "replace" in c]) == 1 else 0
                return subprocess.CompletedProcess(args, rc, b"", b"")
        r = Flaky()
        col = make_col(self.d, enforcer=gg.PfEnforcer(runner=r))
        col.ingest("0 45.55.55.55", "decoy", now=0)
        col.flush(now=1)
        col.flush(now=2)
        self.assertEqual(len([c for c in r.calls if "replace" in c]), 2)
        col.flush(now=3)
        self.assertEqual(len([c for c in r.calls if "replace" in c]), 2)   # healthy: no spam
        col.flush(now=100)
        self.assertEqual(len([c for c in r.calls if "replace" in c]), 3)   # periodic re-push

    def test_runner_exception_is_contained(self):
        def boom(*a, **k):
            raise OSError("no pfctl")
        col = make_col(self.d, enforcer=gg.PfEnforcer(runner=boom))
        col.ingest("0 45.54.54.54", "decoy", now=0)
        col.flush(now=1)          # must not raise
        self.assertGreater(col.enforcer.errors, 0)


# ==========================================================================
# Daemon
# ==========================================================================

class DaemonTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        sys.path.insert(0, HERE)
        import importlib.util
        spec = importlib.util.spec_from_file_location("ggd", os.path.join(HERE, "gg-collectord.py"))
        self.ggd = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.ggd)

    def cfg(self, **over):
        c = {"blocklist_path": os.path.join(self.d, "bl.txt"),
             "ring_path": os.path.join(self.d, "log", "decisions.log"),
             "state_path": os.path.join(self.d, "db", "offsets.json"),
             "table_path": os.path.join(self.d, "db", "bantable.json"),
             "whitelist": ["203.0.113.0/24"],
             "read_existing": True,
             "sources": [{"path": os.path.join(self.d, "decoy.log"), "source": "decoy"},
                         {"path": os.path.join(self.d, "auth.log"), "source": "auth"}]}
        c.update(over)
        p = os.path.join(self.d, "config.json")
        with open(p, "w") as fh:
            json.dump(c, fh)
        return p

    def test_config_validation(self):
        bad = [{"typo_key": 1},
               {"sources": [{"path": "/x", "source": "nope"}]},
               {"sources": [{"path": "relative.log", "source": "decoy"}]},
               {"whitelist": ["10.0.0.0/33"]},
               {"blocklist_path": "relative.txt"},
               {"enforce": {"mode": "pfctl", "table": "bad name"}},
               {"policy": {"no_such": 1}},
               {"policy": {"prefix_v4_len": 4}},
               {"asn_db": "/nonexistent/asn.tsv"},                     # AUDIT S7
               {"enforce": {"mode": "file", "kill_state": False}},
               {"sources": [{"path": 5, "source": "decoy"}]},
               {"sources": [{"path": "/x", "source": "decoy", "typo": 1}]},
               {"policy": {"asn_watch": 5}},
               {"whitelist": "10.0.0.0/8"}]
        for b in bad:
            with self.assertRaises(ValueError, msg=str(b)):
                self.ggd.load_config(self.cfg(**b))

    def test_check_and_version(self):
        with open(os.path.join(self.d, "decoy.log"), "w") as fh:
            fh.write("1700000000 45.60.60.60\n")
        with open(os.path.join(self.d, "auth.log"), "w") as fh:
            fh.write(ssh_fail("45.61.61.61") + "\n")
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(self.ggd.main(["--config", self.cfg(), "--check"]), 0)
        self.assertIn(gg.__version__, out.getvalue())
        err = io.StringIO()
        with redirect_stderr(err):
            self.assertEqual(self.ggd.main(["--config", self.cfg(typo=1)]), 2)

    def test_once_end_to_end_and_restart_persistence(self):
        import time as _t
        nowi = int(_t.time())
        with open(os.path.join(self.d, "decoy.log"), "w") as fh:
            fh.write("%d 45.60.60.60\n%d 192.168.1.9\n" % (nowi, nowi))
        with open(os.path.join(self.d, "auth.log"), "w") as fh:
            for _ in range(3):
                fh.write(ssh_fail("45.61.61.61") + "\n")
        p = self.cfg()
        self.ggd.run(self.ggd.load_config(p), once=True)
        with open(os.path.join(self.d, "bl.txt")) as fh:
            body = fh.read()
        self.assertIn("45.60.60.60", body)
        self.assertIn("45.61.61.61", body)
        self.assertNotIn("192.168.1.9", body)
        # Restart: nothing re-read, bans restored.
        self.ggd.run(self.ggd.load_config(p), once=True)
        with open(os.path.join(self.d, "bl.txt")) as fh:
            self.assertIn("45.60.60.60", fh.read())
        mode = os.stat(os.path.join(self.d, "db", "bantable.json")).st_mode & 0o777
        self.assertEqual(mode, 0o600)

    def test_tailer_skips_overlong_line_and_handles_rotation(self):
        path = os.path.join(self.d, "t.log")
        with open(path, "w") as fh:
            fh.write("A" * (gg.MAX_LINE_BYTES * 3) + "\n1 45.62.62.62\n")
        t = self.ggd.Tailer(path, "decoy")
        self.assertEqual(list(t.read_new()), ["1 45.62.62.62"])
        os.unlink(path)
        with open(path, "w") as fh:
            fh.write("2 45.62.62.63\n")
        self.assertEqual(list(t.read_new()), ["2 45.62.62.63"])

    def test_check_probes_sources(self):
        with open(os.path.join(self.d, "decoy.log"), "w") as fh:
            fh.write("this is not a decoy line\n" * 30)          # wrong format
        with open(os.path.join(self.d, "auth.log"), "w") as fh:
            fh.write("sshd[1]: Accepted publickey for admin\n" * 30)   # no failures: fine
        out = io.StringIO()
        with redirect_stdout(out):
            rc = self.ggd.main(["--config", self.cfg(), "--check"])
        self.assertEqual(rc, 3)
        self.assertIn("NO-MATCH", out.getvalue())
        self.assertIn("NO-EVENTS", out.getvalue())

    def test_new_source_starts_at_end_of_file(self):
        # AUDIT B3: first start must not replay history.
        with open(os.path.join(self.d, "decoy.log"), "w") as fh:
            fh.write("1700000000 45.64.64.64\n")
        with open(os.path.join(self.d, "auth.log"), "w") as fh:
            fh.write("")
        p = self.cfg(read_existing=False)
        cfg = self.ggd.load_config(p)
        self.ggd.run(cfg, once=True)
        with open(os.path.join(self.d, "bl.txt")) as fh:
            self.assertNotIn("45.64.64.64", fh.read())

    def test_bad_config_types_exit_2(self):
        err = io.StringIO()
        with redirect_stderr(err):
            self.assertEqual(self.ggd.main(["--config", self.cfg(policy={"asn_watch": 5}), "--check"]), 2)
            self.assertEqual(self.ggd.main(["--config", self.cfg(asn_db="/nope"), "--check"]), 2)

    def test_corrupt_ban_table_is_kept_and_alerted(self):
        cfg = self.ggd.load_config(self.cfg())
        self.ggd.ensure_dirs(cfg)
        with open(cfg["table_path"], "w") as fh:
            fh.write("{not json")
        col = self.ggd.build_collector(cfg)
        self.ggd.load_table(cfg["table_path"], col, now=5)
        self.assertIn("ban table unreadable", col.ring.read_text())
        self.assertTrue(any(f.startswith("bantable.json.corrupt-")
                            for f in os.listdir(os.path.dirname(cfg["table_path"]))))

    def test_check_flags_wrong_format_auth_log(self):
        # RE-AUDIT 4: a wrong file configured as "auth" must not pass silently.
        with open(os.path.join(self.d, "decoy.log"), "w") as fh:
            fh.write("%d 45.60.60.60\n" % 1700000000)
        with open(os.path.join(self.d, "auth.log"), "w") as fh:
            fh.write("12,34,56,some,csv,row\n" * 30)
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(self.ggd.main(["--config", self.cfg(), "--check"]), 3)
        self.assertIn("NO-MATCH", out.getvalue())

    def test_health_alerts_on_clock_skew(self):
        cfg = self.ggd.load_config(self.cfg())
        self.ggd.ensure_dirs(cfg)
        col = self.ggd.build_collector(cfg)
        t = self.ggd.Tailer(os.path.join(self.d, "decoy.log"), "decoy")
        t.lines, t.parsed, t.stale = 100, 100, 90
        self.ggd.health_report(col, [t], now=1)
        self.assertIn("clock is in sync", col.ring.read_text())

    def test_health_alerts_on_dead_source(self):
        cfg = self.ggd.load_config(self.cfg())
        self.ggd.ensure_dirs(cfg)
        col = self.ggd.build_collector(cfg)
        t = self.ggd.Tailer(os.path.join(self.d, "auth.log"), "auth")
        t.lines, t.parsed = 500, 0
        self.ggd.health_report(col, [t], now=1)
        self.assertIn("0 recognised", col.ring.read_text())

    def test_unban_ip_and_covering_prefix(self):
        col = make_col(tempfile.mkdtemp())
        for i in range(1, 8):
            col.ingest("0 45.2.3.%d" % i, "decoy", now=i)
        self.assertTrue(col.table.is_active("45.2.3.0/24", 10))
        self.assertEqual(sorted(col.unban("45.2.3.2", 10)), ["45.2.3.0/24", "45.2.3.2"])
        self.assertFalse(col.table.is_active("45.2.3.0/24", 10))
        self.assertEqual(col.unban("not-an-ip", 10), [])
        self.assertEqual(col.unban("45.9.9.9", 10), [])

    def test_unban_request_reaches_running_state(self):
        import time as _t
        with open(os.path.join(self.d, "decoy.log"), "w") as fh:
            fh.write("%d 45.63.63.63\n" % int(_t.time()))
        p = self.cfg()
        cfg = self.ggd.load_config(p)
        self.ggd.run(cfg, once=True)
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(self.ggd.main(["--config", p, "--unban", "45.63.63.63"]), 0)
            self.assertEqual(self.ggd.main(["--config", p, "--unban", "rm -rf /"]), 2)
        self.ggd.run(cfg, once=True)
        with open(os.path.join(self.d, "bl.txt")) as fh:
            self.assertNotIn("45.63.63.63", fh.read())
        self.assertFalse(os.path.exists(self.ggd.unban_path(cfg)))
        with redirect_stdout(out):
            self.assertEqual(self.ggd.main(["--config", p, "--status"]), 0)

    def test_example_config_is_valid(self):
        cfg = self.ggd.load_config(os.path.join(HERE, "config.example.json"))
        self.assertEqual(cfg["enforce"]["mode"], "pfctl")


if __name__ == "__main__":
    unittest.main(verbosity=2)
