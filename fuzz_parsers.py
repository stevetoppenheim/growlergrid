#!/usr/bin/env python3
"""Mutation fuzzer for the GrowlerGrid log parsers.

Feeds 300,000 mutated log lines to every parser. Fails (exit 1) if a raw
parser raises, or if the public parse_event() ever returns a non-canonical or
invalid IP. Run:  python3 fuzz_parsers.py
"""
import sys, random, ipaddress
import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import growlergrid as gg
rng = random.Random(99)
seeds = {
 "firewall": ['<134>1 2026-12-20T10:00:00 fw filterlog 1 - [meta sequenceId="1"] 5,,,a,igb0,match,block,in,4,0x0,,52,1,0,DF,6,tcp,60,45.1.1.1,203.0.113.1,5000,22,0,S',
              '<134>1 x fw filterlog 1 - [m] 5,,,a,igb0,match,block,in,6,0x00,0x00000,64,tcp,6,80,2a01::1,2001:db8::1,40000,443,0,S',
              'block in on igb0 proto tcp from 45.1.1.1 port 4 to 10.0.0.1 port 22'],
 "auth": ['sshd[1]: Failed password for invalid user admin from 45.3.3.3 port 4242 ssh2',
          "audit: Web GUI authentication error for user 'root' from: 45.7.7.7",
          'pam: authentication failure; logname= uid=0 rhost=45.7.7.8  user=bob'],
 "http": ['45.4.4.4 - - [20/Dec/2026:10:00:00 +0000] "GET /.env HTTP/1.1" 404 0 "-" "Go-http-client/1.1"',
          '<134>1 2026-12-20T10:00:00+00:00 fw haproxy 1 - [m] 45.4.4.4:51234 [20/Dec/2026:10:00:00.1] fe be/s 0/0/1/2/3 401 5 - - ---- 1/1/0/0/0 0/0 {nuclei} "GET /x HTTP/1.1"',
          '{"request":{"remote_ip":"45.8.8.10","headers":{"User-Agent":["sqlmap"]}},"status":403}'],
 "suricata": ['{"event_type":"alert","src_ip":"198.51.100.7","proto":"TCP","dest_ip":"1.2.3.4","dest_port":"x","alert":{"severity":"1"}}'],
 "decoy": ['1700000000 203.0.113.9', '2a01::5 extra'],
}
alphabet = list(' ,.:;"\'[]{}()-/\\\t0123456789abcdefABCDEF') + ["from ", "port ", "block", "in", "\x00", "\u202e", "é"]
def mutate(s):
    s = list(s)
    for _ in range(rng.randint(1, 8)):
        op = rng.random(); i = rng.randrange(len(s) + 1)
        if op < 0.4 and s: s[min(i, len(s)-1)] = rng.choice(alphabet)
        elif op < 0.7: s.insert(i, rng.choice(alphabet))
        elif s: del s[min(i, len(s)-1)]
    return "".join(s)
crashes = bad = events = 0
for src, ss in seeds.items():
    parser = gg.DEFAULT_PARSERS[src]
    for n in range(60000):
        line = mutate(rng.choice(ss))
        try:
            ev = parser(line)
        except Exception as e:
            crashes += 1
            if crashes < 6: print("CRASH", src, repr(line)[:120], repr(e))
            continue
        ev = gg.parse_event(line, src)          # public API: must be canonical
        if ev is not None:
            events += 1
            try:
                ipaddress.ip_address(ev.ip)
                assert ev.ip == ev.ip.strip() and "[" not in ev.ip
            except (ValueError, AssertionError):
                bad += 1
                if bad < 6: print("BAD IP", src, repr(ev.ip), repr(line)[:100])
total = 60000 * len(seeds)
print("fuzz lines: %d  events: %d  raw-parser exceptions: %d  invalid IPs: %d" % (total, events, crashes, bad))
sys.exit(1 if crashes or bad else 0)
