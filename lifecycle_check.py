#!/usr/bin/env python3
"""Lifecycle check of the REAL gg-collectord process: launch, enforce, rotate,
unban, status, stop, restart (reboot), corrupt state, bad config, health.

Uses a stand-in pfctl that keeps a table file, so it runs on any Linux/macOS
box. On OPNsense use TESTING.md's on-box checklist for the real pf.
Run:  python3 lifecycle_check.py
"""
import json
import os
import signal
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
D = tempfile.mkdtemp(prefix="gglife-")
PF = os.path.join(D, "pf.table")
CALLS = os.path.join(D, "pfctl.calls")
results = []


def check(name, ok, detail=""):
    results.append((name, bool(ok)))
    print("%-58s %s %s" % (name, "PASS" if ok else "FAIL", detail))


def fake_pfctl():
    p = os.path.join(D, "pfctl")
    with open(p, "w") as fh:
        fh.write('#!/bin/sh\necho "$*" >> %s\n'
                 'case "$*" in *"-T replace -f"*) eval last=\\${$#}; cp "$last" %s ;; esac\n' % (CALLS, PF))
    os.chmod(p, 0o755)
    return p


def table():
    try:
        with open(PF) as fh:
            return {l.strip() for l in fh if l.strip() and not l.startswith("#")}
    except OSError:
        return set()


def covered(ip):
    import ipaddress
    a = ipaddress.ip_address(ip)
    for e in table():
        try:
            if a in ipaddress.ip_network(e, strict=False):
                return True
        except ValueError:
            pass
    return False


def ring():
    try:
        with open(CFG["ring_path"]) as fh:
            return fh.read()
    except OSError:
        return ""


def wait(pred, timeout=6.0):
    end = time.time() + timeout
    while time.time() < end:
        if pred():
            return True
        time.sleep(0.1)
    return pred()


def append(src, text):
    with open(SRC[src], "a") as fh:
        fh.write(text)


def now5424():
    return time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime())


def ssh(ip, user="root", ts=None):
    return "<38>1 %s fw sshd 99 - - Failed password for %s from %s port 50000 ssh2\n" % (
        ts or now5424(), user, ip)


def cli(*args):
    return subprocess.run([sys.executable, os.path.join(HERE, "gg-collectord.py"), "--config", CP] + list(args),
                          capture_output=True, text=True, timeout=30)


def start():
    return subprocess.Popen([sys.executable, os.path.join(HERE, "gg-collectord.py"), "--config", CP],
                            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)


def stop(p):
    p.send_signal(signal.SIGTERM)
    try:
        p.wait(timeout=10)
        return True
    except subprocess.TimeoutExpired:
        p.kill()
        return False


SRC = {k: os.path.join(D, k + ".log") for k in ("decoy", "auth", "http", "firewall")}
CFG = {"blocklist_path": os.path.join(D, "etc", "blocklist.txt"),
       "ring_path": os.path.join(D, "log", "decisions.log"),
       "state_path": os.path.join(D, "db", "offsets.json"),
       "table_path": os.path.join(D, "db", "bantable.json"),
       "poll_interval": 0.3, "flush_interval": 2, "health_interval": 3,
       "whitelist": ["198.51.100.0/24"],
       "enforce": {"mode": "pfctl", "pfctl_path": fake_pfctl(), "table": "GrowlerGrid_Block"},
       "sources": [{"path": p, "source": k} for k, p in SRC.items()]}
CP = os.path.join(D, "config.json")
with open(CP, "w") as fh:
    json.dump(CFG, fh)

# Old history already in the auth log before the first start (must NOT be banned)
for _ in range(5):
    append("auth", ssh("45.200.0.1"))
for k in ("decoy", "http", "firewall"):
    append(k, "")

print("=" * 72)
print("GrowlerGrid lifecycle check (real daemon, stand-in pfctl)")
print("=" * 72)
r = cli("--check")
check("1 --check validates config and probes sources", r.returncode == 0 and "config OK" in r.stdout)

p = start()
check("2 launch: START logged and pf table pushed at start",
      wait(lambda: "START GrowlerGrid" in ring() and os.path.exists(PF)))
check("3 first start does not replay old history", not covered("45.200.0.1"))

t0 = time.time()
append("decoy", "%d 45.201.0.1\n" % int(time.time()))
for _ in range(3):
    append("auth", ssh("45.201.0.2"))
for i in range(3):
    append("http", '45.201.0.3 - - [%s] "POST /api/login HTTP/1.1" 401 9 "-" "Go-http-client/1.1"\n'
           % time.strftime("%d/%b/%Y:%H:%M:%S +0000", time.gmtime()))
for port in range(1, 15):
    append("firewall", "<134>1 %s fw filterlog 1 - [meta sequenceId=\"1\"] 5,,,a,igb0,match,block,in,4,"
           "0x0,,52,1,0,DF,6,tcp,60,45.201.0.4,203.0.113.1,40000,%d,0,S\n" % (now5424(), port))
for i in range(30):
    append("http", '73.10.10.%d - - [%s] "GET / HTTP/1.1" 200 9 "-" "Mozilla/5.0"\n'
           % (i % 20 + 1, time.strftime("%d/%b/%Y:%H:%M:%S +0000", time.gmtime())))
want = {"45.201.0.1", "45.201.0.2", "45.201.0.3", "45.201.0.4"}
ok = wait(lambda: all(covered(ip) for ip in want))
check("4 decoy, login burst, HTTP 401 burst, port scan all enforced", ok,
      "(%.1f s)" % (time.time() - t0))
check("5 legitimate browsing never enforced", not any(covered("73.10.10.%d" % i) for i in range(1, 21)))
calls = open(CALLS).read() if os.path.exists(CALLS) else ""
check("6 open states killed for new bans", "-k 45.201.0.2" in calls and "-k 0.0.0.0/0 -k 45.201.0.2" in calls)

os.replace(SRC["auth"], SRC["auth"] + ".0")              # log rotation
for _ in range(3):
    append("auth", ssh("45.201.0.5"))
ok7 = wait(lambda: covered("45.201.0.5"))
check("7 log rotation followed", ok7)
if not ok7:
    print("   DEBUG ring tail:", [l for l in ring().splitlines() if "45.201.0.5" in l or "ALERT" in l][-5:])
    print("   DEBUG auth file:", open(SRC["auth"]).read()[:300])

r = cli("--status")
check("8 --status reports active bans", r.returncode == 0 and "45.201.0.1" in r.stdout)
r = cli("--unban", "45.201.0.1")
check("9 --unban while running lifts the ban", r.returncode == 0 and
      wait(lambda: not covered("45.201.0.1")))
time.sleep(2.5)
check("10 unban sticks (not re-added on later flushes)", not covered("45.201.0.1"))
check("11 HEALTH lines written", wait(lambda: "HEALTH engine" in ring(), 8))
append("auth", ssh("45.209.0.8"))                   # a guess, then the decoy: 2 fronts
time.sleep(0.5)
append("decoy", "%d 45.209.0.8\n" % int(time.time()))
wait(lambda: covered("45.209.0.8"), 6)
r = cli("--report")
ra = cli("--report", "--format", "abuseipdb")
check("11b --report documents attackers; only strict-rule attackers are shareable",
      r.returncode == 0 and "attacker report" in r.stdout and "45.201.0.2" in r.stdout
      and ra.returncode == 0 and ra.stdout.startswith("IP,Categories,ReportDate,Comment")
      and "45.209.0.8" in r.stdout                  # in the local report...
      and "45.209.0.8" not in ra.stdout             # ...but 1 guess + decoy is not shareable
      and "45.201.0.1," not in ra.stdout            # unbanned at step 9: not shared
      and "45.201.0.4" not in ra.stdout             # spoofable scan: not shared
      and "73.10.10." not in ra.stdout)

check("12 stop: clean exit on SIGTERM", stop(p))
check("13 stop: STOP logged, state saved",
      "STOP" in ring() and os.path.exists(CFG["table_path"]) and os.path.exists(CFG["state_path"]))

# Reboot: pf table is empty after boot; old lines + stale-timestamp lines must not count
open(PF, "w").close()
for _ in range(5):
    append("auth", ssh("45.202.0.9", ts=time.strftime("%Y-%m-%dT%H:%M:%S+00:00",
                                                       time.gmtime(time.time() - 7200))))
p = start()
check("14 restart: bans back in pf immediately (no unblock gap)",
      wait(lambda: covered("45.201.0.2") and covered("45.201.0.5"), 3))
time.sleep(2)
check("15 restart: stale-timestamp lines are not scored", not covered("45.202.0.9"))
check("16 restart: unbanned address stays unbanned", not covered("45.201.0.1"))
# Positive control: after the restart, FRESH lines are read and enforced
for _ in range(4):
    append("auth", ssh("45.203.0.7"))
check("16b restart: fresh attack lines are still read and enforced",
      wait(lambda: covered("45.203.0.7"), 6))
stop(p)

with open(CFG["table_path"], "w") as fh:
    fh.write("{corrupt")
p = start()
ok = wait(lambda: "ban table unreadable" in ring())
alive = p.poll() is None
check("17 corrupt state: ALERT, file kept, daemon keeps running",
      ok and alive and any(f.startswith("bantable.json.corrupt-") for f in os.listdir(os.path.dirname(CFG["table_path"]))))
stop(p)

bad = dict(CFG)
bad["enforce"] = {"mode": "pfctl", "table": "bad name;reboot"}
with open(CP, "w") as fh:
    json.dump(bad, fh)
r = cli("--check")
r2 = subprocess.run([sys.executable, os.path.join(HERE, "gg-collectord.py"), "--config", CP],
                    capture_output=True, text=True, timeout=20)
check("18 bad config: --check exit 2 and daemon refuses to start", r.returncode == 2 and r2.returncode == 2)

failed = [n for n, ok in results if not ok]
print("-" * 72)
print("LIFECYCLE: %s (%d/%d)" % ("PASS" if not failed else "FAIL", len(results) - len(failed), len(results)))
sys.exit(1 if failed else 0)
