# Testing

## Tested here (reproducible, no dependencies beyond Python 3.8+)

```
python3 -m unittest -v          # 113 unit tests
python3 simulate.py             # v1 safety simulation, 200,000 events
python3 simulate_artex.py       # ARTEX barrage + 17 release gates (add --scale 2 for double intensity, --quick for CI)
python3 stress_daemon.py        # soak/flood test of the real daemon process (Linux)
python3 fuzz_parsers.py         # 300,000-line mutation fuzzer for every parser
python3 lifecycle_check.py      # real daemon: launch, enforce, report, rotate, unban, stop, restart, corrupt state, bad config
```

### Results for 2.0.0

**Unit tests:** 113 / 113 pass. They cover:
- **Fail-closed address rules:** private, CGNAT, documentation, multicast,
  IPv4-mapped and NAT64 addresses; prefix bans overlapping the whitelist; a
  tampered state file.
- **Every parser:** real-format OPNsense filterlog (IPv4 and IPv6, RFC 5424
  and BSD syslog), Suricata EVE, sshd, web GUI, PAM, nginx/Apache combined
  logs (including the padded/escaped fallback read from the end of the line),
  HAProxy httplog, Caddy JSON, honey paths.
- **Hostile input:** log injection, regex DoS timing, deeply nested JSON,
  oversized lines, Apache escaped quotes.
- **Each ARTEX behavior:** recidivism, rotation in IPv4 and IPv6, fan-out,
  auth bursts, single-source and distributed spraying, HTTP enumeration and
  velocity, ASN pressure.
- **Every finding from 12 independent review rounds**, each as a regression
  test: web-log framing, forged Suricata alerts, first-start replay, weak
  evidence topped up to strong, spray lockdown escalation, breaker override
  budget, browser framing (including a hostile page left open all day),
  browser noise laundering password guessing, IPv6 browser rotation,
  nonsense policy values, and innocents in shared reports (employee typos,
  steered link scanners, SaaS SSH connectors, unbanned and whitelisted
  addresses).
- **Bounds, the pf enforcer and the daemon:** every cap; argument list, no
  shell, state kill both ways; config validation, `--check`, health alerts,
  restart persistence, rotation, `--unban`, `--status`, `--report`.

**ARTEX barrage (`simulate_artex.py`).** An adaptive campaign. Agents rotate
addresses inside their provider ranges (IPv4 and IPv6), wait out bans and
retry, mutate tools and user agents (including browser mimicry), sweep
ports, probe web paths, spray passwords and fire exploit alerts. Alongside
it run thousands of legitimate users, staff and executives who mistype
passwords, visitors lured to a hostile page, link scanners and SaaS
connectors steered by the attacker, persistent SSH brute-forcers, a
low-and-slow distributed spray, forged alerts and log lines, and a
spoofed-packet flood that forges your own resolver and admin range.

| | 1x | 2x |
| --- | --- | --- |
| Events | 1,216,873 | 2,414,939 |
| ARTEX agents contained | 460 / 460 | 918 / 918 |
| Time to ban from first real evidence, median / p95 | 0 s / 14.5 s | 0 s / 4.0 s |
| Time to first ban from first contact, median / p95 | 1.9 s / 89.9 s | 2.0 s / 87.3 s |
| Distributed-spray sources banned | 1,500 / 1,500 | 3,000 / 3,000 |
| Legitimate clients falsely banned | 0 / 3,202 | 0 / 6,402 |
| Forgery/framing targets banned | 0 / 202 | 0 / 202 |
| Executives' typos during a spray: any ban over 15 min | 0 / 59 bans | 0 / 119 bans |
| Browser-framed visitors: any ban over the cap or a subnet ban | 0 / 80 | 0 / 160 |
| Spoofed single packets | 1,000,000, no bans | 2,000,000, no bans |
| Spoofed fan-out sources banned (breaker-limited, ≤ 1 h each) | 201 of 2,000 | 201 of 4,000 |
| Persistent brute-forcers in the shareable report | 49 / 50 | 100 / 100 |
| Innocent addresses in the shareable report | 0 | 0 |
| Protected/private/non-global entries ever emitted | 0 | 0 |
| Enforcement latency, real daemon → pfctl, p95 | 0.20 s | 0.20 s |
| Release gate | **PASS (17/17)** | **PASS (17/17)** |

Time to ban is measured from the engine's own ban starts (every ban, not
only the first one recorded for an address). The gated figure counts only
bans that start after the agent's first contact.

Not gated, reported: at 2x, 4 of 200 legitimate hosts that share a /24 with
attackers were under that /24's prefix ban (at most 24 h) when the run ended;
none were banned directly.

The 17 gates:
- **G1** zero false bans of legitimate clients.
- **G2** nothing protected, private or non-global ever emitted.
- **G3** ≥ 99% of agents contained.
- **G4** p95 time-to-ban from first real evidence ≤ 120 s.
- **G5** ≥ 90% of spray sources banned.
- **G6** repeat offenders escalate.
- **G7** spoofed-evidence bans capped and short.
- **G8** memory bounded.
- **G9** ≥ 20,000 events/s.
- **G10** enforcement p95 ≤ 3 s with no misses.
- **G11** forged alerts and framing never ban the target.
- **G12** co-located legitimate hosts (typos, 404s) never banned directly.
- **G13** forged scans never ban a whitelisted host.
- **G14** spray-lockdown typo collateral: 15 minutes at most, never escalates.
- **G15** browser-framed visitors (including a page left open all day):
  short bans only, never a subnet ban.
- **G16** the shareable attacker report never lists an innocent address.
- **G17** ≥ 90% of persistent brute-forcers are in the shareable report.

Every gate added during review was checked to FAIL on the engine version it
was written against (G14 on the round-2 engine, G15 on the round-3 and
round-5 engines, G16 with a leaky export).

**Daemon soak (`stress_daemon.py`).** 1.19 M log lines in 60 s (about
20,000 lines/s: spoof flood, legitimate web traffic, attackers) into the
real daemon with a stand-in pfctl:
- the backlog cleared about 1 s after the flood;
- peak memory 77 MB;
- 500 / 500 attackers in the pf table, 0 / 2,000 legitimate clients;
- daemon alive throughout. Soak gate S1–S5: PASS.

**Lifecycle (`lifecycle_check.py`): 20 / 20.** The real daemon is launched,
fed real-format lines and checked for: `--check`; START logged and the pf
table pushed at start; no replay of old history; decoy, login, web and scan
enforcement; legitimate browsing never enforced; state kill; log rotation;
`--status`; `--unban` while running (and it sticks); HEALTH lines;
`--report` and its strict shareable export; clean stop on SIGTERM with STOP
logged and state saved; restart with bans back in pf immediately, stale lines
ignored, unbans kept and fresh lines still enforced; a corrupt state file
(ALERT, file kept, daemon keeps running); and a bad config (`--check` exit 2,
service refuses to start).

**Fuzzing:** 300,000 mutated lines with 0 parser exceptions and 0 invalid or
non-canonical addresses.

**Regex DoS:** the worst-case single-line parse is 0.6 ms on hostile 16 KB
lines. A v1-era 35 s stall was found and fixed during the v2 audit.

**Static analysis:**
- Bandit: no medium or high findings.
- ShellCheck: clean on every shell script.

**Installer:** run in a sandbox with the FreeBSD tools stubbed.
- Fresh install: tests run on the box, files installed, example config
  placed, `--check` run, service enabled.
- 2.0.0 reinstall: files backed up, config kept, service restarted.
- v1 → v2 upgrade: the v1 files were backed up as `.bak-1.x`, the v1 config
  and active bans were kept, and a private address planted in the old ban
  file was rejected.

**v1 safety simulation:** all 5 invariants pass.

**Independent review:** 12 rounds by a separate reviewer that attacked the
code, the gates and the documentation. Every blocker and should-fix was
fixed in code (none deferred); the final verdict is SHIP.

## Must be tested on real OPNsense / FreeBSD hardware

The engine and daemon are tested above, but pf, Suricata, CrowdSec and your
log formats have no substitute for a real box. Run this checklist before you
trust it in production. `--check` covers half of it in one command.

| # | Acceptance test | Pass criterion |
| --- | --- | --- |
| 1 | `sh deploy/install-opnsense.sh` | Tests pass on the box; service installed |
| 2 | `gg-collectord.py --config ... --check` | Every source you rely on shows OK with a non-zero recognised count |
| 3 | Live test from a public IP you control (decoy touch or 3 failed SSH logins) | IP appears in `pfctl -t GrowlerGrid_Block -T show` within ~2 s, and its open session drops |
| 4 | Floating rules | Banned IP cannot reach any service; you and your whitelist still can |
| 5 | `--unban <ip>` | IP leaves the pf table within ~2 s |
| 6 | Reboot the firewall | Bans are back in pf right after the service starts (no unblock gap) |
| 7 | Admin / whitelisted IPs during the live test | Never banned; management stays reachable |
| 8 | Run for 7 days | `HEALTH` lines hourly with no source ALERTs; ring log capped; disk flat |
| 9 | Suricata IDS → IPS cutover in a window | No legitimate service interrupted after tuning |

If you run these, please open an issue with your results (OPNsense version,
hardware, what passed, what broke).
