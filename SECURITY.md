# Security policy

## Supported versions

| Version | Supported |
| --- | --- |
| 2.0.x | Yes |
| 1.x | No. It has known weaknesses fixed in 2.0.0 (see CHANGELOG.md); please upgrade |

## Reporting a vulnerability

Please do not open a public issue for a security problem. Use GitHub's
**Security → Report a vulnerability** (private advisory) on this repository,
or use the contact page at https://www.opey.org/opeyit/contact/ (mark it "GrowlerGrid security").
Include the version, your OPNsense version, the log line or input that
triggers it (sanitised), and what you expected. You will get an
acknowledgement, and a fix or mitigation will be released as quickly as the
issue allows.

## Security model in one page

**What GrowlerGrid does:** reads local logs, decides which source addresses are
hostile, and blocks them at your own firewall. It never contacts an attacker
and never opens a network socket.

**Trust boundaries**
- **Log lines are hostile input.** Attackers control usernames, URLs, user
  agents and packet sources. Every parser:
  - caps line length (16 KB);
  - parses in bounded time: each pattern is tried once from a fixed anchor,
    with no catastrophic regex backtracking (worst case about 1 ms on a
    hostile 16 KB line);
  - strips the syslog header, then reads the client address only from the
    first field of the real message, or from the end of the line where
    sshd writes it, never from attacker-controlled text;
  - is fuzzed with 300,000 mutated lines.
  An address only becomes a ban after re-validation as a globally routable IP.
- **Fail-closed address rules.** Private, loopback, link-local, ULA, CGNAT,
  documentation, reserved and multicast addresses, IPv4-mapped forms of them,
  and anything in your whitelist can never be banned. A prefix ban that would
  overlap your whitelist is refused.
- **Spoofable evidence is weak.** A blocked packet, or a Suricata alert
  without app-layer evidence of an established TCP session (Suricata only
  sets `app_proto` after stream reassembly, and GrowlerGrid also requires 3+
  packets in and 2+ out), proves nothing about its source.
  Such evidence bans only through fan-out (one source probing many targets).
  Those bans last at most 1 hour, a circuit breaker limits them per minute,
  and they never count towards prefix or ASN escalation. A forged scan can
  therefore cause a short ban of its forged source: whitelist the outside
  servers you depend on.
- **Old log lines don't count.** A new source starts at end-of-file. Lines
  carrying a timezone-aware timestamp (OPNsense's RFC 5424 syslog, Suricata
  EVE, web access logs, decoy epochs) that are older than the scoring window
  are ignored, so a restart doesn't replay them. Lines without one (BSD
  syslog) are scored at read time. If most of a source's lines arrive stale,
  an ALERT tells you to fix that host's clock.
- **Command execution.** In `pfctl` mode the daemon runs only the absolute
  `pfctl_path`, with a fixed argument list and `shell=False`. The table name
  is validated against `^[A-Za-z_][A-Za-z0-9_]{0,30}$`, and every address is
  re-parsed immediately before use.
- **State files** are written atomically with mode 0600, refusing symlinks
  where the OS supports it. On load they are re-filtered through the same
  address rules, so a tampered state file cannot inject a protected address.
- **Privileges.** On OPNsense the daemon runs as root because loading pf
  tables needs it. On a separate Linux decoy host, the systemd unit runs it
  unprivileged with `NoNewPrivileges`, `ProtectSystem=strict` and no network
  address families.

**Known limits (by design)**
- A forged *scan* (many ports, one forged source) can earn that forged
  source a short ban, at most 1 hour. These bans are rate-limited: at most
  `breaker_max_weak_bans` (200) per minute, plus at most
  `breaker_override_max` (20) per minute for sources that keep scanning
  through an open breaker. Whitelist the outside servers you depend on.
- During a large spoofed flood the circuit breaker holds back packet-only
  bans. A scanner that shows nothing but blocked packets is then banned after
  about 3 minutes of sustained scanning rather than on its first burst.
- During an active distributed password spray, `spray_lockdown` bans any new
  source failing the attacked username on its first failure. That can include
  the real user's typo. Such a ban is always exactly 15 minutes: it never
  raises the offence count, never escalates and never feeds prefix or ASN
  bans. The lockdown lasts while 5 or more distinct sources have failed that
  username within the last hour, so on a public box a name like `root` can
  stay locked for long periods. Whitelist known user networks, or set it to
  false.
- Web requests made by a browser (or by a client whose User-Agent isn't
  logged, such as HAProxy without header capture) can be caused by a hostile
  page the visitor opened, even one left open in a background tab. They
  earn a 15-minute ban; from a source's 8th such ban within 24 hours
  (`browser_repeat_bans`) the bans escalate but never exceed 1 hour
  (`weak_max_ban`). They never feed a /24 or /48 prefix ban or the ASN fast
  path. A web-portal password guesser posing as a browser therefore gets
  about 180 guesses a day per address: use MFA and the portal's own
  lockout.
- Services that fetch attacker-supplied URLs with a scripted User-Agent
  (webhook testers, link checkers) can be pointed at your honey paths and
  earn a full ban. Whitelist the ones you depend on. Capture the User-Agent in your
  proxy logs so scripted attackers get full bans from web evidence alone.
- A source that earns 3 spray-lockdown bans within 6 hours is treated as a
  sprayer and escalates. That includes a real user with a forgotten password
  retrying an attacked username: the 3rd retry escalates to 1 hour.
- **Sharing reports.** `--report --format abuseipdb|crowdsec|list` includes
  an address only if it **kept failing logins (SSH, web GUI, PAM) after
  being banned**: within 24 hours, 5+ bans each backed by its own failed
  logins, or 4+ such bans with 6+ failures in total, on 2+ different
  usernames (stored only as short hashes). Spoofable and
  browser-made bans don't count, and neither do decoy touches, IDS alerts or
  web evidence on their own: link scanners, crawlers and webhook testers can
  be steered into those, but not into failing logins. It also must not have
  been unbanned since or be on the whitelist now. Prefix bans are never
  exported. Release gates check that no legitimate, framed, spoofed,
  whitelisted, typo-making or steered-scanner address is ever exported
  (G16) and that persistent brute-forcers are (G17).
  The 2-username rule stops a service you can tell to "test" an SSH/SFTP
  login to your box (backup, pipeline or deploy connectors) from being
  steered into a report: it always tries one username. Residual cases: a
  shared address (carrier-grade NAT, a campus or corporate proxy) where
  several real users keep mistyping through 5 bans in a day, or a steered
  service that lets the attacker vary the username. Keep SSH and the web GUI
  off the WAN (Part 0 of the install guide), whitelist your users' and
  partners' networks, and review every export before you upload it: nothing
  is ever reported automatically.
- **Never publish or link your decoy's address.** Email link scanners and
  crawlers fetch whatever they're sent; a decoy address in a mailed link can
  get a scanner banned locally (it is never shared under the rules above). The AbuseIPDB comment holds only the GrowlerGrid
  version and evidence categories: no usernames, paths, or your addresses.
  You remain responsible for what you upload.
- A source IP identifies the last hop, not the person behind it.
- An attacker with an unlimited supply of clean, unrelated addresses that each
  stay under every threshold is not stopped by GrowlerGrid alone. The
  distributed-spray, prefix, ASN and CrowdSec community layers narrow this
  gap; they do not close it.
- GrowlerGrid does not replace patching, MFA, or keeping management
  interfaces off the internet.
