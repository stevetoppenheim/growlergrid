#!/usr/bin/env python3
"""Soak / flood test of the REAL gg-collectord process (not just the engine).

Starts the daemon in pfctl mode with a stand-in pfctl that records calls, then
floods its log files for --seconds at --rate lines per second: a spoofed
packet flood, legitimate web traffic, and a population of attackers (failed
logins, HTTP probing, decoy touches). It measures:

  * whether the daemon keeps up (backlog drains after the flood stops)
  * peak memory (RSS) of the daemon process
  * that attackers end up in the pf table and legitimate clients do not
  * that the daemon is still alive and pushing to pf at the end

Linux only (reads /proc for RSS). Run:  python3 stress_daemon.py
"""
import argparse
import json
import os
import random
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))


def rss_mb(pid):
    try:
        with open("/proc/%d/status" % pid) as fh:
            for ln in fh:
                if ln.startswith("VmRSS:"):
                    return int(ln.split()[1]) / 1024.0
    except OSError:
        return 0.0
    return 0.0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seconds", type=int, default=60)
    ap.add_argument("--rate", type=int, default=20000, help="log lines per second")
    args = ap.parse_args()
    rng = random.Random(7)
    d = tempfile.mkdtemp(prefix="ggsoak-")
    calls = os.path.join(d, "pfctl.calls")
    fake = os.path.join(d, "pfctl")
    with open(fake, "w") as fh:
        fh.write("#!/bin/sh\necho \"$*\" >> %s\nif [ \"$4\" = \"-T\" ]; then cp \"$7\" %s/pf.table; fi\n"
                 % (calls, d))
    os.chmod(fake, 0o755)
    srcs = {k: os.path.join(d, k + ".log") for k in ("firewall", "auth", "http", "decoy")}
    for p in srcs.values():
        open(p, "w").close()
    cfg = {"blocklist_path": os.path.join(d, "bl.txt"), "ring_path": os.path.join(d, "r.log"),
           "state_path": os.path.join(d, "o.json"), "table_path": os.path.join(d, "t.json"),
           "poll_interval": 0.5, "flush_interval": 2, "whitelist": ["198.51.100.0/24"],
           "enforce": {"mode": "pfctl", "pfctl_path": fake, "table": "GrowlerGrid_Block"},
           "sources": [{"path": p, "source": k} for k, p in srcs.items()]}
    cp = os.path.join(d, "config.json")
    with open(cp, "w") as fh:
        json.dump(cfg, fh)
    proc = subprocess.Popen([sys.executable, os.path.join(HERE, "gg-collectord.py"), "--config", cp],
                            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    time.sleep(1.0)

    attackers = ["91.%d.%d.%d" % (rng.randrange(256), rng.randrange(256), rng.randrange(1, 255))
                 for _ in range(500)]
    legit = ["73.%d.%d.%d" % (rng.randrange(256), rng.randrange(256), rng.randrange(1, 255))
             for _ in range(2000)]
    fhs = {k: open(p, "a", buffering=1 << 20) for k, p in srcs.items()}
    written = peak = 0.0
    t_start = time.time()
    batch = max(1, args.rate // 20)
    while time.time() - t_start < args.seconds:
        tick = time.time()
        stamp = time.strftime("%d/%b/%Y:%H:%M:%S +0000", time.gmtime(tick))
        for _ in range(batch):
            r = rng.random()
            if r < 0.70:
                ip = "%d.%d.%d.%d" % (rng.randrange(1, 224), rng.randrange(256), rng.randrange(256),
                                      rng.randrange(1, 255))
                fhs["firewall"].write(
                    '<134>1 2026-12-20T10:00:00 fw filterlog 1 - [m] 5,,,a,igb0,match,block,in,4,0x0,,'
                    '52,1,0,DF,17,udp,60,%s,203.0.113.1,5000,%d,0\n' % (ip, rng.randrange(1, 65535)))
            elif r < 0.88:
                fhs["http"].write('%s - - [%s] "GET /p/%d HTTP/1.1" 200 9 "-" '
                                  '"Mozilla/5.0"\n' % (rng.choice(legit), stamp, rng.randrange(999)))
            elif r < 0.95:
                fhs["auth"].write("sshd[1]: Failed password for %s from %s port 4 ssh2\n"
                                  % (rng.choice(["root", "admin", "ceo"]), rng.choice(attackers)))
            elif r < 0.99:
                fhs["http"].write('%s - - [%s] "GET /.env HTTP/1.1" 403 9 "-" '
                                  '"Go-http-client/1.1"\n' % (rng.choice(attackers), stamp))
            else:
                fhs["decoy"].write("%d %s\n" % (int(time.time()), rng.choice(attackers)))
        for fh in fhs.values():
            fh.flush()
        written += batch
        peak = max(peak, rss_mb(proc.pid))
        sleep = 0.05 - (time.time() - tick)
        if sleep > 0:
            time.sleep(sleep)
    flood_secs = time.time() - t_start
    for fh in fhs.values():
        fh.close()
    total_bytes = sum(os.path.getsize(p) for p in srcs.values())

    # Drain: wait until the daemon's saved offsets reach the end of every file
    drain_start = time.time()
    drained = False
    while time.time() - drain_start < 120:
        peak = max(peak, rss_mb(proc.pid))
        try:
            with open(cfg["state_path"]) as fh:
                offs = json.load(fh)
            done = sum(min(v["offset"], os.path.getsize(k)) for k, v in offs.items())
            if done >= total_bytes:
                drained = True
                break
        except (OSError, ValueError, KeyError):
            pass
        time.sleep(0.5)
    drain_secs = time.time() - drain_start
    alive = proc.poll() is None
    proc.terminate()
    try:
        proc.wait(timeout=15)
    except subprocess.TimeoutExpired:
        proc.kill()
    table = set()
    try:
        with open(os.path.join(d, "pf.table")) as fh:
            table = {l.strip() for l in fh if l.strip() and not l.startswith("#")}
    except OSError:
        pass

    def covered(ip):
        return ip in table or (ip.rsplit(".", 1)[0] + ".0/24") in table
    att_banned = sum(1 for ip in attackers if covered(ip))
    legit_banned = sum(1 for ip in legit if covered(ip))
    n_calls = sum(1 for _ in open(calls)) if os.path.exists(calls) else 0
    alerts = [l for l in open(cfg["ring_path"]) if " ALERT " in l] if os.path.exists(cfg["ring_path"]) else []
    sustained = written / flood_secs

    print("=" * 66)
    print("gg-collectord soak test")
    print("=" * 66)
    print("lines written ................ %d in %.0f s (%.0f lines/s)" % (written, flood_secs, sustained))
    print("backlog drained after flood .. %s in %.1f s" % ("yes" if drained else "NO", drain_secs))
    print("daemon peak memory (RSS) ..... %.1f MB" % peak)
    print("daemon alive at end .......... %s" % alive)
    print("attackers in pf table ........ %d / %d" % (att_banned, len(attackers)))
    print("legit clients in pf table .... %d / %d" % (legit_banned, len(legit)))
    print("pfctl invocations ............ %d" % n_calls)
    print("alerts raised ................ %d %s" % (len(alerts), ("(" + alerts[0].strip()[:70] + ")") if alerts else ""))
    gates = [("S1 daemon survived the flood", alive),
             ("S2 kept up: backlog drained within 30 s", drained and drain_secs <= 30),
             ("S3 peak RSS <= 256 MB", peak <= 256),
             ("S4 >= 99% of attackers enforced in pf", att_banned >= 0.99 * len(attackers)),
             ("S5 zero legitimate clients enforced", legit_banned == 0)]
    print("-" * 66)
    failed = 0
    for name, ok in gates:
        print("%-52s %s" % (name, "PASS" if ok else "FAIL"))
        failed += not ok
    print("SOAK GATE: %s" % ("PASS" if not failed else "FAIL"))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
