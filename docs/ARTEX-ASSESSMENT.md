# ARTEX threat assessment and GrowlerGrid 2.0.0 remediation

Prepared Dec 20, 2026 from the brief *"ARTEX Autonomous Penetration-Testing
Framework: Comprehensive Threat Analysis & Defense Model (OPNsense Edge
Hardening & cryptsecure Quantum-Safe Relay Integration)"*, checked against
public reporting, and tested against GrowlerGrid v1 and v2.

## 1. Verdict

GrowlerGrid **v1 was not adequate against ARTEX**. Testing found 12
weaknesses. The two worst:
- its firewall log source could not read real OPNsense logs at all;
- bans never escalated for an attacker who simply waited them out.

**v2.0.0 closes all 12, plus 2 more found during the v2 security audit.** It
adds the edge controls the brief calls for that a log-driven daemon can
implement. It passes every release gate in an adaptive ARTEX barrage
simulation at 1x and 2x intensity:
- every agent caught and blocked (median about 1 second after it first shows itself);
- every distributed-spray source banned;
- zero legitimate clients banned.

The remaining gaps are listed in section 7. They are either outside a
firewall daemon's reach (patching, MFA, management-plane exposure) or roadmap
items (TLS fingerprinting).

## 2. ARTEX in brief

ARTEX is an open-source, Go-based multi-agent framework. A planner agent
breaks an objective into "intents" and worker agents run real security tools
in parallel against an LLM back end, writing results into a shared asset graph
and a per-task exploration graph, then planning again. It invents no new
vulnerabilities. It automates the slow parts of an intrusion and runs them
at machine speed, retrying and mutating when blocked.

Public reporting is consistent with the brief:
- Published July 2026 by "Autumn-27" under AGPL-3.0.
- Removed in October 2026 after it was tied to real intrusions.
- Continued in community forks.
- Reported in use by state-sponsored and financially motivated groups for
  reconnaissance, credential attacks and web exploitation.

Sources:
- [Hive Security](https://hivesecurity.gitlab.io/blog/artex-autonomous-attackers/)
- [IT-Connect](https://www.it-connect.fr/artex-framework-offensif-ia-cest-quoi/)
- [SiliconReport (on Microsoft and Amazon threat-intel findings)](https://www.siliconreport.com/state-hackers-integrate-artex-ai-framework-microsoft-says)
- [ARTEX Global Edition, defensive fork](https://github.com/jiwoochris/artex-global)

The vendor pages listed in the brief were not independently retrieved for
this assessment.

**What matters for an edge defense:**
- **Speed.** The brief reports targeting-to-privileged-access in under 3
  hours.
- **Parallel workers from many addresses.**
- **Credential spraying.**
- **Automated surface mapping.**
- **Payload mutation.**
- **Retry-on-block.**

Static signatures and one-shot IP bans are exactly what this design defeats.

## 3. Scope

The brief has two halves:
- **OPNsense edge** controls: this assessment and GrowlerGrid.
- **cryptsecure relay** controls (post-quantum key exchange, replay guards,
  zero key custody, relay quotas): these belong to the cryptsecure products,
  not to GrowlerGrid, and are not assessed here.

## 4. The brief's edge controls, mapped

| Brief control / signal | GrowlerGrid 2.0.0 | Status |
| --- | --- | --- |
| `rate_limit_auth_and_api_bursts` | Failed-login scoring (3 failures in 10 min = ban); 401/403/429 bursts on web/API logs; request velocity | **Implemented** (detect-and-ban; for inline per-request rate limiting also use HAProxy) |
| `failed_auth_fanout` | Many usernames from one source; one username failing from 5+ sources in an hour (distributed spray), banning every source | **Implemented** |
| `request_velocity_spikes` | Per-source requests per 60 s | **Implemented** |
| `ua_anomalies` | Automation or empty user agents as a weak hint, never enough alone (ARTEX can mimic browsers) | **Implemented** |
| `ids_ips_behavioral_anomaly_rules` | Suricata alerts weighted by severity and protocol; fan-out scan detection; behavior scoring, not strings | **Implemented** |
| Auto-quarantine on multi-target fan-out and enumeration bursts | Fan-out (12+ ports/hosts in 60 s), honey paths (`/.env`, `/.git/`, backups, debug endpoints) and 404 enumeration scoring, enforced in pf with a state kill | **Implemented** |
| Per-source and per-ASN limits | Per-source scoring; offline ASN map: ASNs under attack pressure or on your watch list ban on half the evidence (no wholesale ASN bans) | **Implemented** |
| `geo_asn_and_feed_blocklists` | CrowdSec community feed (unchanged); ASN fast path; prefix escalation. Country blocking stays a native OPNsense GeoIP alias, your choice | **Implemented / native** |
| `strict_egress_and_management_isolation` | Outbound rule blocks callbacks to banned hosts (install guide 2.3). Management exposure and VLAN segmentation are OPNsense configuration (checklist in section 8) | **Partly code, partly config** |
| Anomalous TLS client fingerprints | Not consumed yet (Suricata can log JA3/JA4 to EVE) | **Roadmap** |

## 5. v1 weaknesses found, and the v2 fix

Each was demonstrated against the v1 code before fixing, and each fix has a
regression test.

| # | v1 weakness | Severity vs ARTEX | v2 fix |
| --- | --- | --- | --- |
| 1 | Firewall parser grabbed the first IP-like token. On real OPNsense filterlog lines that is the timestamp, so **every line was dropped**; the source was dead | Critical | Proper filterlog CSV parsing (IPv4 and IPv6, RFC 5424 and BSD syslog) |
| 2 | Offence count reset when a ban expired, so **every return got 15 min again** | Critical | 30-day offence memory: 15 min → 1 h → 6 h → 24 h → 3 d → 7 d |
| 3 | Ban list reached pf only on the URL-table alias refresh (often hourly) | Critical | `pfctl` table replace within ~1 s |
| 4 | Banning never cut **existing** connections (pf passes established states) | High | State kill, both directions, for every new ban |
| 5 | Rotation inside a /24 or IPv6 /64 meant one fresh ban per address | High | IPv6 keyed per /64; prefix escalation to /24 and /48 |
| 6 | No login or web/API log sources (password spraying invisible) | High | `auth` and `http` sources; burst, spray and distributed-spray detection |
| 7 | One spoofable blocked packet banned its source, so a forged packet could ban your DNS resolver | High | Packet evidence is weak: bans only via fan-out, at most 1 h, breaker-limited |
| 8 | Logged PASS and outbound lines could count as attacks | Medium | Inbound block/reject only |
| 9 | IPv4-mapped IPv6 (`::ffff:10.0.0.5`) bypassed the whitelist | Medium | Unwrapped before every check |
| 10 | Non-global ranges (CGNAT, documentation, reserved) were bannable | Medium | Only globally routable unicast is ever banned |
| 11 | Attacker-chosen username could frame another IP (first IP in the line wins) | Medium | Parsers anchor to daemon-written fields at the end of the line |
| 12 | Ban table unbounded | Medium | Hard caps on every table and on the emitted list |
| 13 | *(found in v2 audit)* Regex backtracking: one crafted 16 KB line stalled the legacy parser for 35 s | High | Linear token parser; worst case now under 1 ms; regression test |
| 14 | *(found in v2 audit)* OPNsense HAProxy logs would not have parsed (a dead source again) | High | HAProxy `httplog` and syslog-wrapped access logs; `--check` source probe and hourly health alerts so a dead source is loud |

## 6. Test evidence (2.0.0)

| Test | Result |
| --- | --- |
| Unit tests | 113 / 113 pass, including a regression test for every finding of 12 independent review rounds |
| ARTEX barrage, 1x: 1.22 M events, 460 adaptive agents (rotating v4 and v6, retry after ban, mutating, browser mimicry), 1,500-source distributed spray, 3,202 legitimate clients, framing and forgery, hostile web pages, steered link scanners and SSH connectors, persistent brute-forcers, 1 M spoofed packets | 17 / 17 gates pass: 100% of agents contained; time to ban from first real evidence median 0 s, p95 14.5 s; 100% of spray sources banned; 0 false bans; 0 framed; 0 innocents in the shareable report; 49 / 50 brute-forcers shareable |
| ARTEX barrage, 2x: 2.41 M events, 918 agents, 3,000 spray sources, 6,402 legitimate clients, 2 M spoofed packets | 17 / 17 gates pass: 100% contained, p95 4.0 s from first real evidence, 100% spray banned, 0 false bans, 0 innocents shared, 100 / 100 brute-forcers shareable |
| Spoofed fan-out flood (2,000 to 4,000 forged scanners) | Weak bans held to about 200 by the breaker, none longer than 1 h; protected upstreams never blocked |
| Enforcement latency, real daemon to `pfctl` | ~0.2 s (p95 0.20 s) |
| Daemon soak: 1.19 M lines in 60 s at the real process | Kept up (backlog cleared in ~1 s), peak 77 MB RSS, 500/500 attackers enforced, 0/2,000 legitimate clients enforced |
| Lifecycle, real daemon (start, enforce, report, rotate, unban, stop, restart, corrupt state, bad config) | 20 / 20 |
| Parser fuzzing, 300,000 mutated lines | 0 crashes, 0 invalid addresses |
| Regex DoS, hostile 16 KB lines against every parser | Worst case 0.6 ms |
| Bandit static analysis | No medium or high findings |
| ShellCheck on installer, uninstaller, rc.d | Clean |
| Installer, sandboxed (FreeBSD tools stubbed) | Fresh install OK; v1 → v2 upgrade OK: config and active bans kept, v1 files backed up, a private address planted in the old ban file rejected |
| v1 safety simulation (200,000 events) | All 5 invariants pass |

## 7. Residual risk

- **Not yet run on real OPNsense hardware.** pf, Suricata and syslog formats
  were modelled from documented formats and real-format samples. Run the
  acceptance checklist in [TESTING.md](../TESTING.md). `--check` reports
  whether each of your log sources actually parses.
- **Address-unlimited attackers.** Clean, unrelated addresses that each stay
  under every threshold (no decoy touch, fewer than 3 failed logins, no shared
  /24 or ASN pressure) are not stopped by GrowlerGrid alone. The distributed
  spray, prefix, ASN and CrowdSec community layers narrow this; MFA closes it
  for credentials.
- **Forged scans.** A forged multi-port scan can earn its forged source a
  short ban (at most 1 hour). Rate-limited to 200 per minute, plus at most 20
  per minute for sources that keep scanning through an open breaker.
  Whitelisted addresses are never banned, so whitelist the outside servers
  you depend on.
- **Breaker hold-open.** During a sustained spoofed flood the breaker holds
  back packet-only bans. A scanner that shows nothing but blocked packets is
  then banned after about 3 minutes of sustained scanning. Decoy, login,
  web and exploit evidence are unaffected.
- **Browser-made web requests.** A hostile page can make visitors' browsers
  hit your 403/404 pages, even from a page left open in a tab. That evidence
  earns a 15-minute ban; from a source's 8th such ban in 24 hours the bans
  grow but never exceed 1 hour, and they never feed a prefix or ASN ban
  (gate G15, including a page left open all day). The trade-off: an agent
  that attacks a **web or API login portal** with a browser User-Agent and
  nothing else gets about 180 guesses a day per address (about 560 without
  the repeat rule), not the near-zero an escalating ban gives. SSH and OPNsense web-GUI logins (the `auth` source),
  the decoy, IDS alerts and honey paths from scripted clients still escalate
  normally. Protect web portals with MFA and their own lockout.
- **Third-party URL fetchers.** Webhook testers, link checkers and similar
  services that fetch attacker-supplied URLs often use a scripted
  User-Agent. Pointed at `/.env`, they can earn that service's address a
  full ban. Whitelist the outside services you depend on.
- **Spray lockdown collateral.** During an active distributed spray, a real
  user who mistypes the attacked username is banned for 15 minutes. That ban
  never escalates, however often it happens (gate G14). The lockdown lasts
  while 5+ distinct sources fail that username within an hour. Configurable;
  whitelist known user networks.
- **Suricata on the box.** The established-session test (app-layer evidence
  plus packet counts) is modelled on Suricata's documented behavior.
  Confirm it with the on-box checklist.
- **Heavy spoof flood plus a packet-only scanner.** Spoofable-only state has
  its own capped pool (25,000 sources). Under a very large flood, a scanner
  that shows only packet evidence (never touching the decoy, a login or a web
  service) can age out of that pool before reaching the fan-out threshold. Real
  evidence from any other source is protected from eviction.
- **TLS fingerprinting** (JA3/JA4) is not scored yet.
- **Decoy log transport.** The decoy runs on a separate host. Getting its log
  onto the firewall is part of the base recipe and unchanged in v2; `--check`
  shows it as MISSING until it arrives.
- **Simulations are models.** They test the engine's logic and the real
  daemon's behavior under load, not every behavior of a real ARTEX deployment.

## 8. Management-plane checklist (OPNsense configuration, from the brief)

These are not GrowlerGrid code, but ARTEX's top entry vector is exposed
management consoles and weak credentials:

- [ ] Web GUI and SSH not reachable from WAN (System → Settings →
      Administration: listen interfaces = LAN/VPN only). Reach them over VPN.
- [ ] SSH: key-only (password login disabled), root login restricted.
- [ ] Web GUI: TOTP two-factor for every admin (System → Access → Servers →
      Local + Timebased One Time Password).
- [ ] Any internet-facing login (VPN portal, reverse proxy, apps) behind MFA;
      its logs feed GrowlerGrid's `auth`/`http` sources.
- [ ] DMZ and relay hosts on their own VLAN with rules that deny new
      connections into the LAN and management networks.
- [ ] Egress from the decoy host and DMZ limited to what they need.
- [ ] Suricata in IPS mode after tuning; ET Open rules auto-updating.
- [ ] CrowdSec community blocklist enrolled.
- [ ] Firmware current; config backed up off-box.
