#!/usr/bin/env python3
"""ARTEX barrage simulation and release gate for GrowlerGrid.

An adaptive, deterministic simulation of an ARTEX-style autonomous campaign
against the GrowlerGrid engine, run together with heavy legitimate traffic and
a spoofed-packet flood. Attackers REACT to being blocked: they rotate to a new
address in their pool, or wait out the ban and retry.

This is a logic-level simulation of the engine, not a test on real OPNsense
hardware (see TESTING.md for the on-box acceptance checklist). Every number it
prints is measured, and every release gate is asserted.

Run:  python3 simulate_artex.py            (full barrage, ~1.5M events)
      python3 simulate_artex.py --quick    (smaller, for CI)
"""
import argparse
import collections
import heapq
import ipaddress
import json
import os
import random
import statistics
import subprocess
import sys
import tempfile
import time

import growlergrid as gg

HOUR = 3600.0
SEED = 2026_12_20
PROTECTED = ["9.9.9.9/32", "198.51.100.0/24"]   # your resolver + your admin/VPN range
PROTECTED_NETS = [ipaddress.ip_network(c) for c in PROTECTED + [
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "100.64.0.0/10"]]


def fl4(src, dport, proto="tcp", dst="203.0.113.10"):
    pnum = "6" if proto == "tcp" else "17"
    return ('<134>1 2026-12-20T10:00:00-05:00 fw filterlog 1 - [meta sequenceId="1"] '
            '5,,,a1,igb0,match,block,in,4,0x0,,52,1,0,DF,%s,%s,60,%s,%s,40000,%d,0,S'
            % (pnum, proto, src, dst, dport))


def fl6(src, dport, dst="2001:db8:1::10"):
    return ('<134>1 2026-12-20T10:00:00-05:00 fw filterlog 1 - [meta sequenceId="1"] '
            '5,,,a1,igb0,match,block,in,6,0x00,0x00000,64,tcp,6,80,%s,%s,40000,%d,0,S'
            % (src, dst, dport))


def ssh_fail(ip, user):
    return "sshd[9]: Failed password for %s from %s port 50000 ssh2" % (user, ip)


def gui_fail(ip, user):
    return "audit: Web GUI authentication error for user '%s' from: %s" % (user, ip)


def http(ip, status, path, ua):
    return '%s - - [20/Dec/2026:10:00:00 +0000] "GET %s HTTP/1.1" %d 100 "-" "%s"' % (
        ip, path, status, ua)


def suri(ip, sev, sid, proto="TCP", established=True):
    flow = {"pkts_toserver": 6, "pkts_toclient": 5} if established else {"pkts_toserver": 1, "pkts_toclient": 0}
    extra = {"app_proto": "http"} if established else {}
    return json.dumps(dict({"event_type": "alert", "src_ip": ip, "dest_ip": "203.0.113.10",
                       "dest_port": 443, "proto": proto, "flow": flow}, **extra, **{
                       "alert": {"severity": sev, "signature_id": sid}}))


TOOL_UAS = ["Go-http-client/1.1", "python-requests/2.32", "nuclei/3.3", "curl/8.9",
            "sqlmap/1.8", "Mozilla/5.0 (X11; Linux x86_64) Chrome/131.0"]  # last = mimicry
BROWSER_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0"
PROBE_PATHS = ["/.env", "/.git/config", "/api/v1/users", "/admin", "/wp-login.php",
               "/actuator/env", "/server-status", "/backup.zip", "/api/swagger.json",
               "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php", "/cgi-bin/luci"]


class Sim:
    def __init__(self, scale, workdir):
        self.rng = random.Random(SEED)
        self.scale = scale
        self.d = workdir
        asn_path = os.path.join(workdir, "asn.tsv")
        with open(asn_path, "w") as fh:
            fh.write("45.80.0.0\t45.95.255.255\t64496\tZZ\tHOSTING-A\n")
            fh.write("91.200.0.0\t91.215.255.255\t64497\tZZ\tHOSTING-B\n")
        self.col = gg.Collector(
            gg.BanTable(), gg.Whitelist(extra_cidrs=PROTECTED),
            gg.BlocklistEmitter(os.path.join(workdir, "blocklist.txt")),
            gg.RingLog(os.path.join(workdir, "decisions.log"), max_bytes=2 * 1024 * 1024),
            policy=gg.Policy(), asn=gg.AsnMap.load(asn_path))
        # Measurement only: record EVERY ban start per key (BanRecord.first_seen
        # is the first ban ever, which mis-times re-bans of reused addresses).
        self.ban_starts = collections.defaultdict(list)
        _observe = self.col.table.observe

        def observe(ip, now, *a, **kw):
            was = self.col.table.is_active(ip, now)
            rec = _observe(ip, now, *a, **kw)
            if not was:
                self.ban_starts[ip].append((now, rec.expires_at))
            return rec
        self.col.table.observe = observe
        self.heap = []
        self.seq = 0
        self.events = 0
        self.ingest_wall = 0.0
        self.legit_ips = set()
        self.exec_ips = set()
        self.exec_bans = 0
        self.exec_viol = []
        self.browser_framed = set()
        self.fetchers = set()
        self.bruters = set()
        self.browser_viol = []
        self.worker_stats = {}        # worker id -> dict
        self.spray_sources = set()
        self.spray_first_try = {}
        self.spoof_ips = set()
        self.violations = []
        self.peak_tracked = 0
        self.flushes = 0
        self.recidivists = []
        self.colo_legit = set()          # legit hosts inside attacker /24s (prefix collateral)
        self.framed = set()              # addresses attackers try to frame or forge
        self.attack_pools = []

    # -- plumbing -----------------------------------------------------------
    def at(self, t, fn, *args):
        self.seq += 1
        heapq.heappush(self.heap, (t, self.seq, fn, args))

    def feed(self, line, src, t):
        t0 = time.perf_counter()
        r = self.col.ingest(line, src, now=t)
        self.ingest_wall += time.perf_counter() - t0
        self.events += 1
        return r

    def contained(self, ip, t):
        key = gg.ban_key(ip)
        if self.col.table.is_active(key, t):
            return True
        net = ipaddress.ip_network(key, strict=False)
        plen = 24 if net.version == 4 else 48
        return self.col.table.is_active(str(net.supernet(new_prefix=plen)), t)

    # -- ARTEX worker agents --------------------------------------------------
    def new_v4_pool(self, base_a, base_b, n24):
        pool = []
        for _ in range(n24):
            c = self.rng.randrange(256)
            pool.append(["%d.%d.%d.%d" % (base_a, base_b + self.rng.randrange(16), c, h)
                         for h in self.rng.sample(range(2, 250), 40)])
        return pool

    def spawn_workers(self, n_v4, n_v6):
        n24 = max(3, int(25 * self.scale))
        pools = self.new_v4_pool(45, 80, n24) + self.new_v4_pool(91, 200, n24)
        self.attack_pools = pools
        for w in range(n_v4):
            pool = pools[w % len(pools)]
            ip = pool[self.rng.randrange(len(pool))]
            self.worker_stats[w] = {"ips": {ip}, "first": None, "first_ban": None,
                                    "leaks": 0, "blocked": 0, "v6": False, "pool": pool}
            self.at(self.rng.uniform(0, 2 * HOUR), self.worker_step, w, ip, 0)
        for k in range(n_v6):
            w = n_v4 + k
            p48 = "2a0e:%x:%x" % (0x1000 + k % 6, self.rng.randrange(1, 4096))
            self.worker_stats[w] = {"ips": set(), "first": None, "first_ban": None,
                                    "leaks": 0, "blocked": 0, "v6": True, "p48": p48}
            self.at(self.rng.uniform(0, 2 * HOUR), self.worker_step, w, None, 0)

    def v6_addr(self, w):
        st = self.worker_stats[w]
        # ARTEX v6 worker: new /64 now and then, new address on every request
        sub = st.setdefault("sub", self.rng.randrange(1, 65535))
        if self.rng.random() < 0.05:
            st["sub"] = sub = self.rng.randrange(1, 65535)
        return "%s:%x::%x:%x" % (st["p48"], sub, self.rng.randrange(1, 65536), self.rng.randrange(1, 65536))

    def worker_step(self, t, w, ip, phase):
        st = self.worker_stats[w]
        if st["v6"]:
            ip = self.v6_addr(w)
            st["ips"].add(ip)
        if self.contained(ip, t):
            st["blocked"] += 1
            if st["first_ban"] is None:
                st["first_ban"] = t
            # ARTEX adapts: rotate (60%) or wait out the ban and retry (40%)
            if not st["v6"] and self.rng.random() < 0.6:
                ip = st["pool"][self.rng.randrange(len(st["pool"]))]
                st["ips"].add(ip)
                self.at(t + self.rng.uniform(5, 60), self.worker_step, w, ip, phase)
            else:
                rec = self.col.table.snapshot().get(gg.ban_key(ip)) if ip else None
                wait = (rec.expires_at - t if rec else 900) + self.rng.uniform(30, 600)
                self.at(t + max(wait, 30), self.worker_step, w, ip, phase)
            if st["blocked"] > 40:
                return            # campaign gives up on this worker
            return
        if st["first"] is None:
            st["first"] = t
        st["leaks"] += 1
        r = self.rng
        if phase in (1, 2, 3) and st.get("first_strong") is None:
            st["first_strong"] = t             # real (session-level) evidence from here on
        if phase == 0:                                   # recon: port fan-out
            for _ in range(r.randint(8, 25)):
                port = r.choice([21, 22, 23, 25, 80, 443, 445, 1433, 3306, 3389, 5432,
                                 5900, 6379, 8080, 8443, 9200, 27017, r.randrange(1, 65535)])
                self.feed(fl4(ip, port) if ":" not in ip else fl6(ip, port), "firewall", t)
                t += r.uniform(0.01, 0.2)
            if r.random() < 0.3:
                self.feed("%d %s" % (t, ip), "decoy", t)        # touched the tarpit
                if st.get("first_strong") is None:
                    st["first_strong"] = t
        elif phase == 1:                                 # HTTP probing, mutating UA
            for _ in range(r.randint(3, 10)):
                self.feed(http(ip, r.choice([404, 404, 403, 400, 200]), r.choice(PROBE_PATHS),
                               r.choice(TOOL_UAS)), "http", t)
                t += r.uniform(0.05, 1.0)
        elif phase == 2:                                 # credential attack
            users = ["admin", "root", "ceo", "svc_backup", "vpnuser", "test"]
            for _ in range(r.randint(1, 4)):
                fn = ssh_fail if r.random() < 0.6 else gui_fail
                self.feed(fn(ip, r.choice(users)), "auth", t)
                t += r.uniform(1, 20)
        else:                                            # exploitation, mutating payloads
            self.feed(suri(ip, r.choice([1, 1, 2, 3]), r.randrange(2_000_000, 2_100_000)),
                      "suricata", t)
            t += r.uniform(0.5, 5)
        self.at(t + r.uniform(2, 90), self.worker_step, w, ip, (phase + 1) % 4)

    # -- low-and-slow distributed password spray ------------------------------
    def spawn_spray(self, n):
        targets = ["ceo", "cfo", "svc_backup"]
        for _ in range(n):
            ip = "%d.%d.%d.%d" % (self.rng.choice([31, 37, 62, 77, 82, 89, 109, 176, 178, 188]),
                                  self.rng.randrange(256), self.rng.randrange(256),
                                  self.rng.randrange(1, 255))
            self.spray_sources.add(ip)
            t = self.rng.uniform(0, 6 * HOUR)
            for i in range(self.rng.randint(1, 2)):
                self.at(t + i * self.rng.uniform(600, 3000), self.spray_try, ip,
                        self.rng.choice(targets))

    def spray_try(self, t, ip, user):
        if self.contained(ip, t):
            return
        self.spray_first_try.setdefault(ip, t)
        self.feed(ssh_fail(ip, user), "auth", t)

    # -- legitimate traffic ----------------------------------------------------
    def spawn_legit(self, n_clients, n_staff):
        for _ in range(n_clients):
            ip = "%d.%d.%d.%d" % (self.rng.choice([24, 50, 68, 73, 98, 108, 174, 184]),
                                  self.rng.randrange(256), self.rng.randrange(256),
                                  self.rng.randrange(1, 255))
            self.legit_ips.add(ip)
            self.at(self.rng.uniform(0, 6 * HOUR), self.legit_visit, ip, self.rng.randint(5, 60))
        for i in range(n_staff):
            ip = "%d.%d.%d.%d" % (66, 30 + i % 20, self.rng.randrange(256), self.rng.randrange(1, 255))
            self.legit_ips.add(ip)
            self.at(self.rng.uniform(0, 6 * HOUR), self.staff_login, ip, "staff%d" % i)
        # A busy but legitimate API client and an uptime monitor
        for ip, rate in (("52.10.10.10", 5.0), ("35.20.20.20", 1.0)):
            self.legit_ips.add(ip)
            self.at(0, self.steady_client, ip, rate)

    def legit_visit(self, t, ip, pages):
        for _ in range(pages):
            st = 404 if self.rng.random() < 0.03 else self.rng.choice([200, 200, 200, 304])
            self.feed(http(ip, st, "/page/%d" % self.rng.randrange(500), BROWSER_UA), "http", t)
            t += self.rng.uniform(2, 40)

    def staff_login(self, t, ip, user):
        # Up to two typos, then success (successes are not logged as failures)
        for _ in range(self.rng.choice([0, 0, 1, 2])):
            self.feed(ssh_fail(ip, user), "auth", t)
            t += self.rng.uniform(5, 30)

    # -- executives who mistype on a username that is being sprayed -----------
    def spawn_exec(self, n):
        for i in range(n):
            ip = "64.%d.%d.%d" % (self.rng.randrange(1, 250), self.rng.randrange(256),
                                  self.rng.randrange(2, 250))
            self.exec_ips.add(ip)
            user = ("ceo", "cfo", "svc_backup")[i % 3]
            # occasional typos: morning and afternoon, 3+ hours apart
            t0 = self.rng.uniform(0, 2 * HOUR)
            for t in (t0, t0 + self.rng.uniform(3 * HOUR, 4 * HOUR)):
                self.at(t, self.exec_typo, ip, user)

    def exec_typo(self, t, ip, user):
        self.feed(ssh_fail(ip, user), "auth", t)          # one typo, then success
        rec = self.col.table.snapshot().get(gg.ban_key(ip))
        if rec is not None and rec.expires_at > t:
            self.exec_bans += 1
            if rec.expires_at - t > 900 + 1 or rec.offenses > 1:
                self.exec_viol.append((ip, rec.offenses, rec.expires_at - t))

    # -- visitors whose browsers render a hostile page with <img> tags that
    #    point at the protected site's 403/404 pages (browser framing) --------
    def spawn_browser_framed(self, n):
        base = ["81.2.%d" % (60 + k) for k in range(max(2, n // 8))]
        for i in range(n):
            ip = "%s.%d" % (base[i % len(base)], 10 + i // len(base))
            self.browser_framed.add(ip)
            if i % 4 == 0:
                # the hostile page is left OPEN in a tab: it reloads its images
                # every 16 minutes for the whole run
                start = self.rng.uniform(0, 600)
                for k in range(int(6 * HOUR // 960)):
                    self.at(start + k * 960, self.browser_frame, ip, 3600)
            else:
                for k in range(4):                     # the page is read 4 times
                    self.at(self.rng.uniform(0, 6 * HOUR), self.browser_frame, ip, 900)

    def browser_frame(self, t, ip, cap=900):
        for j in range(20):
            self.feed(http(ip, 403 if j % 2 else 404, "/admin/%d" % j, BROWSER_UA), "http", t)
        for kk in (gg.ban_key(ip), "%s.0/24" % ip.rsplit(".", 1)[0]):
            rec = self.col.table.snapshot().get(kk)
            if rec is not None and rec.expires_at > t and (
                    "/" in kk or (cap == 900 and rec.offenses > 1) or rec.expires_at - t > cap + 1):
                self.browser_viol.append((kk, rec.offenses, rec.expires_at - t))

    # -- third-party URL fetchers (webhook testers, link checkers) that an
    #    attacker points at honey paths: may be banned here, never shared ----
    def spawn_fetchers(self, n):
        for i in range(n):
            ip = "52.%d.%d.%d" % (100 + i % 50, self.rng.randrange(256), self.rng.randrange(2, 250))
            self.fetchers.add(ip)
            for k in range(6):
                self.at(k * HOUR + self.rng.uniform(0, 600), self.fetch_honey, ip)

    def spawn_steered(self, n):
        # email link scanners / crawlers steered into ONE decoy touch or ONE
        # exploit-shaped fetch, repeatedly over the day (attacker mails links)
        for i in range(n):
            ip = "40.94.%d.%d" % (i % 200, self.rng.randrange(2, 250))
            self.fetchers.add(ip)
            for k in range(3):
                self.at(k * 2 * HOUR + self.rng.uniform(0, 900), self.steered_touch, ip, i % 2)

    def spawn_connectors(self, n):
        # SaaS SSH/SFTP connectors steered into "testing" root@your-box hourly
        for i in range(n):
            ip = "34.120.%d.%d" % (i % 200, self.rng.randrange(2, 250))
            self.fetchers.add(ip)
            for k in range(6):
                self.at(k * HOUR + self.rng.uniform(0, 300), self.connector_try, ip)

    def connector_try(self, t, ip):
        self.feed(ssh_fail(ip, "root"), "auth", t)

    def steered_touch(self, t, ip, kind):
        if kind == 0:
            self.feed("%d %s" % (t, ip), "decoy", t)
        else:
            self.feed(suri(ip, 1, 2_000_001), "suricata", t)

    # -- classic persistent SSH brute-forcers (the bulk of real internet noise)
    def spawn_bruteforcers(self, n):
        for i in range(n):
            ip = "%d.%d.%d.%d" % (self.rng.choice([103, 118, 141, 185, 193]), self.rng.randrange(256),
                                  self.rng.randrange(256), self.rng.randrange(2, 250))
            self.bruters.add(ip)
            self.at(self.rng.uniform(0, HOUR), self.brute, ip, 0)

    def brute(self, t, ip, n):
        if n > 4000 or t > 6 * HOUR:
            return
        if not self.contained(ip, t):
            self.feed(ssh_fail(ip, self.rng.choice(["root", "admin", "ubuntu", "test"])), "auth", t)
        self.at(t + self.rng.uniform(5, 15), self.brute, ip, n + 1)

    def fetch_honey(self, t, ip):
        for path in ("/.env", "/.git/config", "/backup.sql"):
            self.feed(http(ip, 404, path, "Go-http-client/1.1"), "http", t)
            t += 0.3

    def steady_client(self, t, ip, rate):
        end = 6 * HOUR
        step = 1.0 / rate
        n = 0
        while t < end and n < int(600 * rate) * (1 if self.scale < 1 else 6):
            self.feed(http(ip, 200, "/api/health", "okhttp/4.12" if rate > 2 else "UptimeBot/1.0"),
                      "http", t)
            t += step
            n += 1

    # -- legitimate hosts that share a /24 with attackers (measured separately) ----
    def spawn_colocated(self, n):
        for i in range(n):
            pool = self.attack_pools[i % len(self.attack_pools)]
            base = pool[0].rsplit(".", 1)[0]
            used = {int(a.rsplit(".", 1)[1]) for a in pool}
            free = [h for h in range(2, 254) if h not in used]
            ip = "%s.%d" % (base, self.rng.choice(free))
            self.colo_legit.add(ip)
            self.at(self.rng.uniform(0, 6 * HOUR), self.legit_visit, ip, self.rng.randint(5, 30))
            self.at(self.rng.uniform(0, 6 * HOUR), self.staff_login, ip, "colo%d" % i)

    # -- forgery campaigns: try to get protected or legitimate hosts banned --------
    def spawn_forgery(self, n):
        victims = sorted(self.legit_ips)[:200] + ["9.9.9.9", "198.51.100.20"]
        for i in range(n):
            v = victims[i % len(victims)]
            self.framed.add(v)
            t = self.rng.uniform(0, 6 * HOUR)
            atk = "91.%d.%d.%d" % (self.rng.randrange(200, 216), self.rng.randrange(256), self.rng.randrange(2, 250))
            self.at(t, self.forge, v, atk)

    def forge(self, t, victim, atk):
        # (a) forged Suricata alerts "from" the victim: a lone SYN, no established flow
        for sev in (1, 2, 2):
            self.feed(suri(victim, sev, 2010935, established=False), "suricata", t)
        # (b) HTTP framing: the attacker's own request carries the victim's IP
        #     inside a space-containing Basic-auth username
        for _ in range(3):
            self.feed('%s - a %s - b [20/Dec/2026:10:00:00 +0000] "GET /admin HTTP/1.1" 401 0 "-" "x"'
                      % (atk, victim), "http", t)
        # (d) a forged multi-port scan "from" a protected host (whitelisted)
        if victim in ("9.9.9.9", "198.51.100.20"):
            for port in range(1, 40):
                self.feed(fl4(victim, port, proto="udp"), "firewall", t + port * 0.05)
        # (c) an sshd username crafted to look like a failure from the victim
        self.feed("sshd[9]: Failed password for invalid user x from %s port 1 from %s port 2 ssh2"
                  % (victim, atk), "auth", t)

    # -- spoofed flood -----------------------------------------------------------
    def spawn_spoof(self, n_single, n_fanout):
        for i in range(n_single):
            t = self.rng.uniform(0, 6 * HOUR)
            if i % 50 == 0:
                src = self.rng.choice(["9.9.9.9", "1.1.1.1", "198.51.100.20"])   # forged upstreams
            else:
                src = "%d.%d.%d.%d" % (self.rng.randrange(1, 224), self.rng.randrange(256),
                                       self.rng.randrange(256), self.rng.randrange(1, 255))
            self.at(t, self.spoof_packet, src)
        # Forged fan-out burst: 2000 random sources each "scanning" 15 ports in one minute
        base = 3 * HOUR
        for _ in range(n_fanout):
            src = "%d.%d.%d.%d" % (self.rng.randrange(1, 224), self.rng.randrange(256),
                                   self.rng.randrange(256), self.rng.randrange(1, 255))
            self.spoof_ips.add(src)
            self.at(base + self.rng.uniform(0, 60), self.spoof_fan, src)

    def spoof_packet(self, t, src):
        self.feed(fl4(src, self.rng.randrange(1, 65535), proto=self.rng.choice(["udp", "tcp"])),
                  "firewall", t)

    def spoof_fan(self, t, src):
        for p in range(15):
            self.feed(fl4(src, 1000 + p, proto="udp"), "firewall", t + p * 0.01)

    # -- periodic flush + invariant checks ----------------------------------------
    def flusher(self, t):
        self.col.flush(now=t)
        self.flushes += 1
        self.peak_tracked = max(self.peak_tracked, self.col.tracked())
        with open(self.col.emitter.path) as fh:
            for ln in fh:
                ln = ln.strip()
                if not ln or ln.startswith("#"):
                    continue
                net = ipaddress.ip_network(ln, strict=False)          # parseable
                first, last = net.network_address, net.broadcast_address
                if not (first.is_global and last.is_global):
                    self.violations.append("non-global emitted: " + ln)
                if any(net.version == pn.version and net.overlaps(pn) for pn in PROTECTED_NETS):
                    self.violations.append("protected emitted: " + ln)
                if any(ipaddress.ip_address(ip) in net for ip in ("9.9.9.9", "198.51.100.20")):
                    self.violations.append("upstream blocked: " + ln)
        if self.col.ring.size() > self.col.ring.hard_cap:
            self.violations.append("ring over cap")
        if t < 7 * HOUR:
            self.at(t + 10, self.flusher)

    def run(self):
        s = self.scale
        self.spawn_workers(int(400 * s), int(60 * s))
        self.spawn_spray(int(1500 * s))
        self.spawn_legit(int(3000 * s), int(200 * s))
        self.spawn_exec(max(6, int(30 * s)))
        self.spawn_browser_framed(max(16, int(80 * s)))
        self.spawn_fetchers(max(5, int(20 * s)))
        self.spawn_steered(max(6, int(30 * s)))
        self.spawn_bruteforcers(max(10, int(50 * s)))
        self.spawn_connectors(max(4, int(10 * s)))
        self.spawn_spoof(int(1_000_000 * s), int(2000 * s))
        self.spawn_colocated(int(100 * s) or 5)
        self.spawn_forgery(int(600 * s) or 20)
        self.at(10, self.flusher)
        t_wall = time.perf_counter()
        while self.heap:
            t, _, fn, args = heapq.heappop(self.heap)
            if t > 7 * HOUR and fn is not self.flusher:
                continue
            fn(t, *args)
        return time.perf_counter() - t_wall


def enforcement_latency(trials=10):
    """Real daemon + fake pfctl: seconds from log append to pf table push."""
    here = os.path.dirname(os.path.abspath(__file__))
    d = tempfile.mkdtemp(prefix="gglat-")
    rec = os.path.join(d, "pfctl.calls")
    fake = os.path.join(d, "pfctl")
    with open(fake, "w") as fh:
        fh.write("#!/bin/sh\necho \"$(date +%%s.%%N) $*\" >> %s\n" % rec)
    os.chmod(fake, 0o755)
    decoy = os.path.join(d, "decoy.log")
    open(decoy, "w").close()
    cfg = {"blocklist_path": os.path.join(d, "bl.txt"),
           "ring_path": os.path.join(d, "r.log"),
           "state_path": os.path.join(d, "o.json"),
           "table_path": os.path.join(d, "t.json"),
           "poll_interval": 0.5,
           "enforce": {"mode": "pfctl", "pfctl_path": fake, "table": "GrowlerGrid_Block"},
           "sources": [{"path": decoy, "source": "decoy"}]}
    cp = os.path.join(d, "config.json")
    with open(cp, "w") as fh:
        json.dump(cfg, fh)
    proc = subprocess.Popen([sys.executable, os.path.join(here, "gg-collectord.py"),
                             "--config", cp], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    lat = []
    try:
        time.sleep(1.5)
        for i in range(trials):
            ip = "45.99.%d.%d" % (i, 7)
            t0 = time.time()
            with open(decoy, "a") as fh:
                fh.write("%d %s\n" % (int(t0), ip))
            deadline = t0 + 10
            seen = False
            while time.time() < deadline and not seen:
                time.sleep(0.05)
                try:
                    with open(rec) as fh:
                        for ln in fh:
                            if ("-k %s" % ip) in ln:
                                lat.append(float(ln.split()[0]) - t0)
                                seen = True
                                break
                except OSError:
                    pass
            if not seen:
                lat.append(float("inf"))
            time.sleep(0.3)
    finally:
        proc.terminate()
        proc.wait(timeout=10)
    return lat


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true", help="10%% scale, for CI")
    ap.add_argument("--scale", type=float, default=1.0, help="barrage intensity multiplier")
    args = ap.parse_args()
    scale = 0.1 if args.quick else args.scale
    d = tempfile.mkdtemp(prefix="ggartex-")
    sim = Sim(scale, d)
    wall = sim.run()
    col = sim.col
    T = 7 * HOUR

    # ---- measurements --------------------------------------------------------
    false_bans = sorted(ip for ip in sim.legit_ips if sim.contained(ip, T - 1) or
                        gg.ban_key(ip) in col.table.snapshot())
    workers = list(sim.worker_stats.values())
    hit = [w for w in workers if w["first"] is not None]
    contained = [w for w in hit if w["first_ban"] is not None]
    snap0 = col.table.snapshot()

    def first_ban_time(w, strict=True):
        # When the ENGINE first had any of this worker's addresses (or their
        # covering prefix) banned at or after its first contact, from the
        # engine's own ban starts -- not when the agent next noticed a block.
        # A ban already running at first contact counts as first contact.
        times = []
        for ip in w["ips"]:
            k = gg.ban_key(ip)
            net = ipaddress.ip_network(k, strict=False)
            sup = str(net.supernet(new_prefix=24 if net.version == 4 else 48))
            for kk in (k, sup):
                for start, end in sim.ban_starts.get(kk, ()):
                    # strict (gated): only bans that START after first contact,
                    # i.e. caused by this agent's own activity. Lenient: a ban
                    # already running at first contact counts as instant.
                    if start >= w["first"] if strict else end > w["first"]:
                        times.append(max(start, w["first"]))
                        break
        return min(times) if times else None
    ttb = [t - w["first"] for w in contained for t in [first_ban_time(w)] if t is not None]
    # From the first REAL (session-level) evidence an agent showed: this is the
    # gated number. Packet-only scanning is reported separately (breaker caveat).
    ttb_strong = [max(0.0, t - w["first_strong"]) for w in contained
                  if w.get("first_strong") is not None for t in [first_ban_time(w)] if t is not None]
    packet_only = [w for w in contained if w.get("first_strong") is None]
    leaks = [w["leaks"] for w in hit]
    sprayed = [ip for ip in sim.spray_sources if ip in sim.spray_first_try]
    spray_banned = [ip for ip in sprayed if gg.ban_key(ip) in col.table.snapshot()]
    snap = col.table.snapshot()
    spoof_banned = [ip for ip in sim.spoof_ips if ip in snap]
    spoof_long = [ip for ip in spoof_banned if snap[ip].expires_at - snap[ip].first_seen
                  > col.policy.weak_max_ban + 1]
    recid = [r for r in snap.values() if r.offenses >= 2]
    framed_banned = sorted(v for v in sim.framed if sim.contained(v, T - 1) or gg.ban_key(v) in snap)
    colo_hit = sorted(ip for ip in sim.colo_legit if sim.contained(ip, T - 1) or gg.ban_key(ip) in snap)
    colo_direct = [ip for ip in colo_hit if gg.ban_key(ip) in snap]
    max_off = max((r.offenses for r in snap.values()), default=0)
    eps = sim.events / sim.ingest_wall if sim.ingest_wall else 0
    lat = enforcement_latency(5 if args.quick else 10)
    lat_ok = [x for x in lat if x != float("inf")]
    p95 = sorted(lat)[max(0, int(len(lat) * 0.95) - 1)]

    def pct(a, b):
        return 100.0 * a / b if b else 100.0

    print("=" * 70)
    print("GrowlerGrid %s  -  ARTEX barrage simulation (scale %.1fx)" % (gg.__version__, scale))
    print("=" * 70)
    print("events ingested ..................... %d" % sim.events)
    print("engine throughput ................... %.0f events/s" % eps)
    print("simulation wall time ................ %.1f s" % wall)
    print("ARTEX workers that attacked ......... %d (v4 + v6 rotating)" % len(hit))
    print("  contained (banned at least once) .. %d (%.2f%%)" % (len(contained), pct(len(contained), len(hit))))
    print("  time to first ban (engine) med/p95 %.1f s / %.1f s" % (
        statistics.median(ttb) if ttb else 0, sorted(ttb)[int(len(ttb) * .95) - 1] if ttb else 0))
    print("  from first real evidence  med/p95 %.1f s / %.1f s" % (
        statistics.median(ttb_strong) if ttb_strong else 0,
        sorted(ttb_strong)[int(len(ttb_strong) * .95) - 1] if ttb_strong else 0))
    lenient = [max(0.0, t - w["first_strong"]) for w in contained
               if w.get("first_strong") is not None for t in [first_ban_time(w, False)]
               if t is not None]
    print("  (counting bans already running) med/p95 %.1f s / %.1f s, not gated" % (
        statistics.median(lenient) if lenient else 0,
        sorted(lenient)[int(len(lenient) * .95) - 1] if lenient else 0))
    print("  packet-only scanners (no session) . %d (not gated; see breaker caveat)" % len(packet_only))
    print("  attack steps that got through ..... median %d, max %d per worker"
          % (statistics.median(leaks) if leaks else 0, max(leaks) if leaks else 0))
    print("  attempts stopped at the edge ...... %d" % sum(w["blocked"] for w in workers))
    print("  addresses used by workers ......... %d" % len(set().union(*[w["ips"] for w in workers])))
    print("prefix bans (/24 v4, /48 v6) ........ %d" % col.prefix_bans)
    print("repeat offenders escalated .......... %d (highest offence count %d)" % (len(recid), max_off))
    print("distributed spray sources ........... %d tried, %d banned (%.1f%%)"
          % (len(sprayed), len(spray_banned), pct(len(spray_banned), len(sprayed))))
    print("legitimate clients .................. %d, falsely banned: %d" % (len(sim.legit_ips), len(false_bans)))
    print("execs mistyping a sprayed username .. %d, lockdown bans %d, any over 15 min or escalated: %d"
          % (len(sim.exec_ips), sim.exec_bans, len(sim.exec_viol)))
    browser_bans = [ip for ip in sim.browser_framed if gg.ban_key(ip) in col.table.snapshot()]
    print("browser-framed visitors (img tags) .. %d, ever banned %d, over 15 min/escalated/prefix: %d"
          % (len(sim.browser_framed), len(browser_bans), len(sim.browser_viol)))
    print("framing/forgery targets ............. %d attacked, banned: %d" % (len(sim.framed), len(framed_banned)))
    print("legit hosts inside attacker /24s .... %d, under a prefix ban at end: %d, banned directly: %d"
          % (len(sim.colo_legit), len(colo_hit), len(colo_direct)))
    print("spoofed single packets .............. %d (single-packet evidence never bans)" % int(1_000_000 * scale))
    print("spoofed fan-out sources ............. %d, banned %d (breaker trips %d), any over %ds: %d"
          % (len(sim.spoof_ips), len(spoof_banned), col.breaker_trips, col.policy.weak_max_ban, len(spoof_long)))
    cap = col.policy.max_tracked + col.policy.max_tracked_weak
    print("peak scoring state .................. %d keys (cap %d: strong %d + weak %d)"
          % (sim.peak_tracked, cap, col.policy.max_tracked, col.policy.max_tracked_weak))
    print("ban table rows / cap ................ %d / %d" % (len(col.table), col.table.max_rows))
    print("ring log size / cap ................. %d / %d bytes" % (col.ring.size(), col.ring.hard_cap))
    print("enforcement latency (daemon->pfctl) . %s s (p95 %.2f s)"
          % (", ".join("%.2f" % x for x in lat), p95))
    print("invariant violations ................ %d" % len(sim.violations))
    print("-" * 70)

    # ---- attacker report (what an operator would share) ----------------------
    with open(col.ring.path, "r", encoding="utf-8", errors="replace") as fh:
        wl = gg.Whitelist(extra_cidrs=PROTECTED)
        report = gg.build_report(fh, now=T, exclude=lambda k: not gg._key_is_bannable(k, wl))
    shared = set(gg.format_report(report, "list").split())
    innocents = (sim.legit_ips | sim.exec_ips | sim.browser_framed | sim.colo_legit |
                 set(sim.framed) | {"9.9.9.9", "198.51.100.20"} | set(sim.spoof_ips) |
                 sim.fetchers)
    shared_innocent = sorted(ip for ip in innocents if gg.ban_key(ip) in shared)
    bruters_shared = [ip for ip in sim.bruters if gg.ban_key(ip) in shared]
    print("persistent SSH brute-forcers ........ %d, in shareable report: %d"
          % (len(sim.bruters), len(bruters_shared)))
    worker_keys = {gg.ban_key(ip) for w in hit for ip in w["ips"]}
    in_report = [a for a in report["attackers"] if a["address"] in worker_keys]
    print("attacker report (decision-log window): %d addresses, %d high-confidence, "
          "%d shareable, %d ARTEX-style; worker addresses ARTEX-style %d of %d; innocents shared: %d"
          % (report["totals"]["addresses"], report["totals"]["high_confidence"],
             report["totals"]["shareable"],
             report["totals"]["artex_style"], sum(1 for a in in_report if a["artex_style"]),
             len(in_report), len(shared_innocent)))

    gates = [
        ("G1 zero false bans of legitimate clients", not false_bans),
        ("G2 nothing protected/private/non-global ever emitted", not sim.violations),
        ("G3 >= 99% of ARTEX workers contained", pct(len(contained), len(hit)) >= 99.0),
        # G4: once an agent shows real (session-level) evidence, 95% are banned
        # within 120 s. Packet-only scanners are reported, not gated (see the
        # breaker caveat in docs/ARTEX-ASSESSMENT.md).
        ("G4 p95 time-to-ban from first real evidence <= 120 s",
         bool(ttb_strong) and sorted(ttb_strong)[int(len(ttb_strong) * .95) - 1] <= 120),
        ("G5 >= 90% of distributed-spray sources banned", pct(len(spray_banned), len(sprayed)) >= 90.0),
        ("G6 repeat offenders escalate", max_off >= 3),
        ("G7 spoofed evidence: bans capped by breaker and <= weak_max_ban", not spoof_long and
         len(spoof_banned) <= col.policy.breaker_max_weak_bans * 2),
        ("G8 memory bounded (state, table, ring)", sim.peak_tracked <= cap and
         len(col.table) <= col.table.max_rows and col.ring.size() <= col.ring.hard_cap),
        ("G9 throughput >= 20,000 events/s", eps >= 20000),
        ("G10 enforcement p95 <= 3 s and no misses", len(lat_ok) == len(lat) and p95 <= 3.0),
        ("G11 forged alerts / framing never ban the target", not framed_banned),
        ("G12 co-located legit hosts (typos, 404s) never banned directly", not colo_direct),
        ("G13 forged scans never ban a whitelisted host", not [v for v in ("9.9.9.9", "198.51.100.20")
                                                             if sim.contained(v, T - 1) or v in snap]),
        ("G14 spray-lockdown typo collateral: 15 min max, no escalation", not sim.exec_viol),
        ("G15 browser-framed visitors: short bans only, never a prefix", not sim.browser_viol),
        ("G16 shareable report never lists an innocent address", not shared_innocent),
        ("G17 >= 90% of persistent brute-forcers are shareable",
         pct(len(bruters_shared), len(sim.bruters)) >= 90.0),
    ]
    failed = 0
    for name, ok in gates:
        print("%-62s %s" % (name, "PASS" if ok else "FAIL"))
        failed += not ok
    if false_bans:
        print("false bans:", false_bans[:10])
    if framed_banned:
        print("framed and banned:", framed_banned[:10])
    if sim.violations:
        print("violations:", sim.violations[:10])
    print("=" * 70)
    print("RELEASE GATE: %s" % ("PASS" if not failed else "FAIL (%d gate(s))" % failed))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
