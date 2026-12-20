# GrowlerGrid

![GrowlerGrid 2.0: an EA-18G Growler tribute, hardened against ARTEX AI attack agents](docs/images/growlergrid-v2.0.0-1280x640.jpg)

**Free, self-maintaining reactive defense for OPNsense, hardened against
ARTEX-style autonomous AI attacks.**

GrowlerGrid turns an OPNsense firewall into a sensor that answers back. It
detects an attack, denies the source at the edge, keeps time-stamped evidence,
and shares the attacker with the community. It never hacks back.

It is named after the EA-18G Growler, which doesn't hunt: it waits for an
enemy radar to switch on, then denies it and pinpoints it. GrowlerGrid does
the same with every port scan, password spray and exploit attempt that
reaches your edge.

Built from native OPNsense features plus one dependency-free Python daemon.
No paid product, and no custom GUI plugin to break on upgrades.

https://github.com/user-attachments/assets/78c39601-8a5b-4dcc-914e-d65d222415b5

> **Version 2.0.0, "ARTEX-hardened".** ARTEX is an open-source framework that
> lets LLM agents run reconnaissance, credential attacks and exploitation in
> parallel. The agents retry when blocked and have been reported in real
> intrusions since mid-2026. v2 was rebuilt and tested against it. See
> [docs/ARTEX-ASSESSMENT.md](docs/ARTEX-ASSESSMENT.md) and the
> [CHANGELOG](CHANGELOG.md).

## Why this matters now

AI attack agents compress an intrusion from days into hours, and they don't
stop when one address is blocked:

- **Under 3 hours** from first contact to privileged access in some ARTEX
  intrusions, per an FBI FLASH alert
  ([eSecurity Planet](https://www.esecurityplanet.com/news/news-fbi-artex-ai-hacking-tool/)).
- **91x** rise in AI-assisted intrusions from July to November 2026
  ([CrowdStrike](https://www.crowdstrike.com/en-us/blog/rise-of-artex-how-security-leaders-must-respond/)).
- **2,900 failed sign-ins a minute** at the peak of one ARTEX campaign, over
  151,000 in total
  ([Microsoft Threat Intelligence](https://microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse)).

The guidance has converged on the same answer: the FBI says defenders may want
core containment to run automatically
([Dark Reading](https://darkreading.com/identity-access-management-security/fbi-artex-human-speed-containment-measures)),
Microsoft recommends deception built for AI agents plus rate limits and
automatic isolation, and Amazon's decoy sensors have caught AI agents carrying
ARTEX operational memories
([SiliconReport](https://www.siliconreport.com/state-hackers-integrate-artex-ai-framework-microsoft-says)).
GrowlerGrid is that answer for an OPNsense edge: decoys, behavior scoring and
automatic, machine-speed containment, free and open source.

## How it protects against ARTEX

| What an ARTEX campaign does | What GrowlerGrid v2 does |
| --- | --- |
| Agents work in parallel and fast | Bans are enforced in pf within about a second, and the attacker's open connections are cut |
| Retries when blocked, waits out bans | Offence memory: every return gets a longer ban (15 min → 1 h → 6 h → 24 h → 3 d → 7 d) |
| Rotates addresses inside its provider's range | IPv6 is scored per /64; hostile hosts clustered in one /24 or /48 earn a prefix ban |
| Sprays passwords, low and slow, from many IPs | Detects one username failing from many sources, and bans every source involved |
| Maps the surface (port sweeps, path enumeration) | Fan-out detection, honey paths (`/.env`, `/.git/`, backups) and 404/401/403 burst scoring on web and API logs |
| Mutates payloads to dodge signatures | Behavior-based evidence scoring, not static strings |
| Floods noise to hide or to cause self-inflicted bans | Spoofable evidence is weak, capped at 1 h and rate-limited, and kept in its own memory pool |

**Tested, not just claimed.** `simulate_artex.py` runs an adaptive ARTEX
campaign: agents rotate addresses, wait out bans and retry, mutate, and spray.
It runs alongside thousands of legitimate users, a spoofed-packet flood,
forged alerts, hostile web pages, steered link scanners and persistent
brute-forcers, and must pass 17 release gates. Results for 2.0.0:

| | 1x barrage | 2x barrage |
| --- | --- | --- |
| Events | 1.22 M | 2.41 M |
| ARTEX agents contained | 460 / 460 | 918 / 918 |
| Time to ban after an agent's first real move, median / p95 | 0 s / 14.5 s | 0 s / 4.0 s |
| Distributed-spray sources banned | 1,500 / 1,500 | 3,000 / 3,000 |
| Legitimate clients falsely banned | 0 of 3,202 | 0 of 6,402 |
| Framing and forgery targets banned | 0 of 202 | 0 of 202 |
| Bans caused by 1 M / 2 M spoofed packets | 0 | 0 |
| Innocent addresses in the shareable attacker report | 0 | 0 |
| Log line → pf enforcement (real daemon) | ~0.2 s | ~0.2 s |

The daemon soak test pushes 1.19 M log lines in 60 s at the real process. It
keeps up (backlog cleared in about 1 s), stays under 80 MB of memory, enforces
all 500 attackers, and bans none of the 2,000 legitimate clients. A 20-step
lifecycle check runs the real daemon through start, enforce, report, unban,
stop, restart and recovery. An independent reviewer attacked the code over 12
rounds; every finding was fixed before release.

These are simulations of the engine and daemon, not a test on your hardware.
Run the on-box acceptance checklist in [TESTING.md](TESTING.md) before you rely
on it.

## The loop

1. **Detect.** Five log sources:
   - Suricata IDS/IPS alerts;
   - an isolated decoy (tarpit);
   - OPNsense firewall blocks;
   - failed logins (sshd, web GUI, PAM);
   - web/API access logs (HAProxy, nginx, Apache, Caddy).
2. **Deny.** Each source is scored on its evidence over a sliding window. Once
   the score crosses the threshold, the collector loads the ban into a pf table
   and kills the attacker's states. CrowdSec runs alongside.
3. **Attribute.** Every decision is logged with its evidence (score, evidence
   kinds, confidence, offence count), and Suricata EVE, packet capture and
   flow records give you time-stamped proof. `--report` turns the log into an
   attacker report that flags **AI-agent (ARTEX-style) attackers**: sources
   that hit you on several fronts, come back after bans, join a distributed
   spray or rotate through a subnet.
4. **Share.** CrowdSec reports to, and consumes, the community blocklist.
   `--report --format abuseipdb` writes a ready-to-upload AbuseIPDB bulk
   report, and `--format crowdsec` a `cscli decisions import` file. Only
   attackers that pass strict rules are exported: addresses that kept
   failing logins after being banned again and again, which no third party
   can forge, cause or steer. Release gate G16 proves no innocent address
   (real users, framed visitors, spoofed sources, steered link scanners)
   leaks into a shared report, and G17 that persistent brute-forcers do get
   shared.

```
gg-collectord.py --config /usr/local/etc/growlergrid/config.json --report
gg-collectord.py --config ... --report --hours 24 --format abuseipdb > abuse.csv
gg-collectord.py --config ... --report --format csv > attackers.csv
```

## Why it is safe

- **Can't lock you out.** Private, loopback, CGNAT, documentation and other
  non-global addresses, and anything you whitelist, can never be banned. That
  includes IPv4-mapped tricks and prefix bans that would overlap them.
- **Hard to turn against you.**
  - A single forged packet bans nothing.
  - Forged alerts with no real session, a crafted username, or a fake
    address planted in a web log don't get another address banned.
  - A hostile web page can't get your visitors banned for long: browser-made
    requests earn short bans (15 minutes, at most 1 hour for a source that
    keeps coming back) and never a subnet ban.
  - A forged *scan* can earn its forged source at most a 1-hour ban,
    rate-limited (200 per minute, plus 20 per minute through an open
    breaker), so whitelist the outside servers you depend on (DNS, NTP, VPN
    peers). Whitelisted addresses are never banned.
  - A crafted or padded log line can't stall the parser or hide the attacker
    from it.
- **Inward-only.** It never contacts an attacker and opens no sockets. It runs
  only the local `pfctl`, with fixed arguments and no shell.
- **Self-maintaining and bounded.** The log trims itself, bans decay, offence
  memory expires after 30 days, every table has a hard cap, and an hourly
  health check alerts you if a log source dies.

See [SECURITY.md](SECURITY.md) for the security model.

## Quick start

On your OPNsense box, from the unpacked release:

```
sh deploy/install-opnsense.sh
```

The installer runs the test suite on the box first, installs the service, and
keeps any existing config and bans. Then add one alias and two floating rules,
and edit your whitelist. Every click is in
**[docs/INSTALL-OPNSENSE.md](docs/INSTALL-OPNSENSE.md)**.

```
gg-collectord.py --config /usr/local/etc/growlergrid/config.json --check    # validate + probe log sources
gg-collectord.py --config /usr/local/etc/growlergrid/config.json --status   # active bans
gg-collectord.py --config /usr/local/etc/growlergrid/config.json --unban 192.0.2.7
```

Verify it yourself first (Python 3.8+, no dependencies):

```
python3 -m unittest -v        # 113 tests
python3 simulate.py           # 200,000-event safety simulation
python3 simulate_artex.py     # ARTEX barrage + 17 release gates (--quick for a short run)
python3 stress_daemon.py      # soak test of the real daemon (Linux)
python3 fuzz_parsers.py       # 300,000-line parser fuzzer
python3 lifecycle_check.py    # real daemon: launch, stop, restart, unban, corrupt state, bad config
```

## Repository layout

| Path | What it is |
| --- | --- |
| `growlergrid.py` | The engine: parsers, evidence scoring, ban table, prefix/ASN logic, emitter, pf enforcer |
| `gg-collectord.py` | The daemon: tails logs, runs the engine, enforces, health checks, `--check/--status/--unban` |
| `config.example.json` | Annotated example config |
| `deploy/install-opnsense.sh` | Installer and upgrader for OPNsense |
| `deploy/uninstall-opnsense.sh` | Uninstaller |
| `deploy/gg-collectord` | FreeBSD/OPNsense rc.d service script |
| `deploy/gg-collectord.service` | systemd unit (optional, separate Linux decoy host) |
| `test_growlergrid.py` | 113 unit tests |
| `simulate.py`, `simulate_artex.py`, `stress_daemon.py`, `fuzz_parsers.py`, `lifecycle_check.py` | Safety simulation, ARTEX barrage, daemon soak, fuzzer, daemon lifecycle |
| `DESIGN.md` | Architecture, threat model, the full Growler recipe |
| `TESTING.md` | What is tested here, the latest results, the on-box acceptance checklist |
| `docs/` | Install guide, ARTEX assessment, GitHub release steps, article, community write-up |
| `CHANGELOG.md`, `SECURITY.md`, `VERSION`, `LICENSE` | Release notes, security policy, version, MIT license |

## Upgrading from v1

Run the installer; it keeps your config and bans, and backs up the v1 files.
v1 configs run unchanged (file mode). To get second-level enforcement and the
state kill, set `"enforce": {"mode": "pfctl"}` and switch the alias to
External (advanced). [docs/INSTALL-OPNSENSE.md](docs/INSTALL-OPNSENSE.md)
covers it.

## Honest limits

- It's a strong layer, not a silver bullet. It doesn't replace patching, MFA,
  or keeping management interfaces off the internet.
- A source IP proves the last hop, not the human behind it.
- An attacker with endless clean, unrelated addresses that each stay under
  every threshold is not stopped by GrowlerGrid alone.
- The pf, Suricata and CrowdSec integration must be validated on your own
  hardware ([TESTING.md](TESTING.md)).

## No hacking back

GrowlerGrid acts only on traffic that comes to you, on your own equipment.
Reaching into another computer without authorization is barred for private
parties under laws such as the U.S. Computer Fraud and Abuse Act, and it
usually hits an innocent, hijacked machine anyway.

## Get GrowlerGrid

1. Download `growlergrid-2.0.0.zip` from the
   [latest release](https://github.com/stevetoppenheim/growlergrid/releases/latest)
   and check it against its `.sha256`.
2. Follow [docs/INSTALL-OPNSENSE.md](docs/INSTALL-OPNSENSE.md): one installer,
   one alias, two floating rules.
3. Run the on-box checklist in [TESTING.md](TESTING.md), then tell us how it
   went. If GrowlerGrid helps you, star the repo so other OPNsense users find it.

## Contributing

This is a community project. The most useful contributions:
- run the on-box acceptance checklist and report your results;
- add parsers for more log sources;
- add TLS fingerprint (JA3/JA4) scoring;
- share Suricata tuning.

Open an issue or a pull request. Report security problems privately (see
[SECURITY.md](SECURITY.md)).

Project page: https://www.opey.org/opeyit/growlergrid/

## Related projects

From the same author:

- **[cryptsecure](https://www.opey.org/opeyit/cryptsecure/)** - an offline Windows app for RSA + AES hybrid encryption of files and messages, where your private key is a portable `.pem` file you own and control, not a black box (with an Outlook and Word add-in).
- **[cryptsecure-broker](https://www.opey.org/opeyit/cryptsecure-broker/)** - a self-hosted WordPress plugin that brokers end-to-end encrypted file exchange between parties (invite, deposit, pickup, recall, hash-chained audit log) while the server never sees plaintext.

## License

MIT. See [LICENSE](LICENSE).
