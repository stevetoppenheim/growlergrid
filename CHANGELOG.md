# Changelog

All notable changes to GrowlerGrid. Versions follow [Semantic Versioning](https://semver.org/).

## [2.0.0] - 2026-12-20 - "ARTEX-hardened"

A security release built against ARTEX, the LLM-driven multi-agent attack
framework reported in live intrusions since mid-2026, and against the same
class of fast, adaptive, multi-source attacks. The full assessment, including
every v1 weakness found and how each was fixed and tested, is in
[docs/ARTEX-ASSESSMENT.md](docs/ARTEX-ASSESSMENT.md).

### Security fixes (v1 weaknesses)
- **Firewall log source never worked on real OPNsense logs.** The v1 parser
  picked the first IP-like token, which on a real `filterlog` line is the
  syslog timestamp, so every line was discarded. v2 parses the filterlog CSV
  fields (IPv4 and IPv6, RFC 5424 and BSD syslog).
- **Repeat offenders were never escalated.** v1 forgot an address as soon as
  its ban expired, so every return got the first 15-minute ban again. v2
  remembers offence history for 30 days (`forget_after`).
- **Logged PASS and outbound lines could be scored as attacks.** v2 only counts
  inbound `block`/`reject` lines.
- **One spoofable packet could ban anyone**, including your DNS resolver. v2
  treats packet-level evidence as weak: it never bans on its own except
  through fan-out, such bans are capped at 1 hour, and a circuit breaker
  limits them during a flood.
- **Whitelist bypasses.** IPv4-mapped IPv6 (`::ffff:10.0.0.5`) and non-global
  ranges (CGNAT `100.64.0.0/10`, documentation, benchmarking, reserved,
  multicast) could be banned. v2 unwraps mapped addresses and only ever bans
  globally routable unicast addresses.
- **Log-injection framing.** An attacker-controlled username containing
  `from <ip> port <n>` could frame another address. Auth parsers anchor to the
  end of the line, where sshd writes the real peer.
- **Unbounded state.** The ban table, scoring state and emitted list are now
  all capped.
- **Slow, incomplete enforcement.** v1 depended on the URL-table alias refresh
  (often hourly) and never cut existing connections. v2 can push the list into
  a pf table within about a second and kill the states of new bans.
- **Regex denial of service** (found during the v2 security audit, before
  release): a crafted line could stall the legacy pf-text parser for 35 s.
  Replaced with a linear token parser.

### Fixed before release by the independent audit
An independent review of the release candidate found these, and every one
has a regression test:
- **Log framing via web usernames.** An nginx or Apache Basic-auth username
  with spaces could carry a fake `IP - user [date] "GET ..."` and frame
  another address. The syslog header is now stripped and the client address
  is read only from the first field of the message.
- **Forged-SYN Suricata alerts counted as strong.** Alerts are strong only
  with an established two-way TCP flow (3+ packets in, 1+ out). Alerts on
  reply traffic (a server you contacted) never ban that server.
- **First start replayed history.** New sources start at end-of-file, and
  timestamped lines older than the scoring window are ignored.
- **Weak evidence topped up to a strong ban.** A strong ban now needs strong
  evidence alone to reach the threshold. Spoofable-only evidence bans only
  through fan-out.
- **A failed pfctl sync was never retried.** It is now retried on the next
  flush, and the table is re-pushed every 60 s.
- **Some bad configs crash-looped behind a "running" service.** See strict
  validation below.
- **A bad state-file row could drop all the rows after it.** Each row is now
  loaded independently. An unreadable file is kept as `.corrupt-<time>` and
  raises an ALERT.
- **Quadratic login regexes.** Each pattern is now tried once from an anchor.
- **Distributed spray side effects.**
  - After a spray, the real user's single typo is no longer banned; a source
    failing an attacked username is banned on its second failure.
  - `--unban` now sticks.
  - Spray bans feed the ASN fast path.
- **NAT64 addresses.** `64:ff9b::/96` is unwrapped to its IPv4 address, so a
  private address can't sneak in through it.
- **Second review round:**
  - **Web-log padding:** an attacker can no longer blind the web source by
    padding its own lines (huge username, escaped-byte path).
  - **Suricata:** "strong" alerts now also require app-layer evidence
    (`app_proto`, which Suricata sets only after stream reassembly) and 2+
    packets out.
  - **Breaker override:** a source that keeps scanning across 3 windows is
    banned even while the circuit breaker is open.
  - **Clock skew:** a source whose lines mostly arrive stale raises an ALERT,
    and HEALTH and `--status` report stale counts.
  - **Login logs:** a wrong-format login log now shows NO-MATCH again.
  - **Spray lockdown** (`spray_lockdown`, on by default): during an active
    spray, a new source failing the attacked username is banned on its first
    failure. Low-and-slow sprays try each address once; the cost (a real
    user's typo during an attack, 15 minutes) is disclosed and configurable.
  - **ASN fast path:** no longer applies to failed logins.
  - **Unban:** unbanning a CIDR lifts every ban inside it.
  - **Fan-out:** kept at 12 targets, which makes forging a scan costlier.
- **Third review round:**
  - **Spray lockdown bans are fixed at 15 minutes.** They no longer raise the
    offence count or feed prefix and ASN bans, and the lockdown ends once
    fewer than 5 sources an hour fail that username. Before this, a public
    box's background noise could escalate a typing admin's ban to days.
  - **Breaker override budget** (`breaker_override_max`, 20 per minute):
    forged sustained scans can no longer ban addresses en masse.
  - **Apache escaped quotes:** the web-log fallback skips a `\"` inside a
    field, so a padded username can't pose as the status code.
  - **Suricata:** `app_proto: "failed"` no longer counts as strong.
  - **Honey paths:** a scripted client (tool or empty User-Agent) asking for
    secrets, VCS metadata, backups or debug endpoints (`/.env`, `/.git/`,
    `/.aws/`, `backup.sql`, `/actuator/env`, PHPUnit `eval-stdin.php`...)
    scores 1.5 per request. From a browser User-Agent it scores like a 404,
    so a hostile page can't make a visitor's browser frame them.
  - **New gate G14:** executives mistype sprayed usernames all day; every
    lockdown ban must stay 15 minutes and never escalate. The v2 engine
    before this round failed it.
  - **G4 timing** now uses every ban start the engine makes. The ban
    record's `first_seen` is the first ban ever, which mis-timed re-bans of
    reused addresses.
  - **Lifecycle check:** a positive control (step 16b) proves fresh lines are
    read and enforced after a restart.
- **Fourth review round:**
  - **Browser framing closed.** A hostile web page or email can make its
    readers' browsers request your 403/404 pages. Requests from a browser (or
    any client whose User-Agent isn't logged) now weigh less (0.5 for
    401/403) and can only ever earn a 15-minute ban that never escalates and
    never contributes to a /24 or /48 prefix ban. Full, escalating bans need
    evidence a third party can't cause: scripted-client requests, failed
    logins, the decoy, or established-session IDS alerts. New gate **G15**;
    the round-3 engine fails it.
  - **Repeat sprayers escalate.** A source's 3rd spray-lockdown ban within
    6 hours escalates like any other attacker (`lockdown_repeat_bans`,
    `lockdown_repeat_window`). An occasional typo stays 15 minutes.
  - **Web-log fallback reads from the end of the line.** Status and
    User-Agent are taken from the server-written tail, skipping escaped
    quotes exactly, so padding can neither steer nor exhaust it.
- **Fifth review round:**
  - **Web-only attackers posing as browsers escalate, within limits.** From
    a source's 8th browser-only ban within 24 hours (`browser_repeat_bans`,
    `browser_repeat_window`), its bans grow up to 1 hour but never feed a
    prefix or ASN ban, so a hostile page left open in a visitor's tab can't
    get their subnet banned (G15 now includes that case; the first version of
    this rule failed it). A browser-UA password guesser on a web portal drops
    from about 560 to about 180 guesses a day per address.
  - Residual risks documented: web-portal guessing rate, third-party URL
    fetchers, and forgotten-password retries during a spray.
- **Sixth and seventh review rounds:**
  - **Browser noise can't launder real attacks.** The browser cap applies
    only when a source's own evidence is under half the threshold, and its
    own evidence survives a capped ban.
  - **Framing never lengthens a real ban.** Browser-repeat bans (≤ 1 h) don't
    raise the offence count.
  - **IPv6 browser-UA rotation:** 16+ /64s in one /48 with browser-only bans
    within an hour earn a capped (≤ 1 h) /48 ban. IPv4 /24s are excluded
    (office NAT).
  - **Policy validation:** non-finite numbers, negative bonuses, booleans or
    fractions for whole-number settings, windows over 30 days and oversized
    limits are rejected by `--check` and at start.
- **Simulator gates hardened.** Legitimate hosts now share subnets with
  attackers. Forged Suricata alerts, HTTP framing and crafted usernames are
  aimed at legitimate and protected hosts. The protected-range check is
  independent of the engine. Time-to-ban is measured from the engine's own
  ban records.
  - **G4** is measured from an agent's first real (session-level) evidence,
    with the original ≤ 120 s limit. Packet-only scanners are reported
    separately.
  - **G12** now has legitimate co-located hosts that mistype passwords and
    hit 404s.
  - **G13** fires forged multi-port scans "from" whitelisted hosts.

### Attacker reporting and sharing
- `--report` summarises the decision log: every attacker with evidence kinds,
  timeline, confidence and offence count, banned subnets, and an
  **ARTEX-style** flag for sources showing 2+ AI-agent behaviours
  (multi-vector, returns after a ban, distributed spray, rotating in a
  subnet).
- `--format text|json|csv|abuseipdb|crowdsec|list`, `--hours N`. AbuseIPDB
  bulk-report CSV and CrowdSec `cscli decisions import` CSV are built in.
- Shareable formats use strict rules: only addresses that kept failing
  logins through repeated bans (5+ bans in 24 h each backed by their own
  failed logins, or 4+ with 6+ failures, on 2+ usernames), not unbanned or
  whitelisted since. The username rule stops SaaS SSH/SFTP connectors
  steered into "testing" a login from being reported. Decoy touches, IDS alerts and web evidence (which link scanners and
  crawlers can be steered into) never make an address shareable. New
  release gates: **G16**, no legitimate, typo-making, framed, spoofed,
  whitelisted or steered-scanner address ever appears in a shared report;
  **G17**, persistent brute-forcers do.
- **Eighth to tenth review rounds** (all on the new code): the ASN fast path
  no longer counts failed logins or browser-made requests; repeated failed
  logins mixed with browser noise escalate (but never feed a prefix ban);
  UNBAN lines and the current whitelist are honoured in reports.
- BAN log lines now record evidence confidence (`ev=strong|weak|capped-*`)
  and the evidence kinds in the window (`vec=`).

### New detection (from the ARTEX threat model)
- Evidence-scored bans over a sliding window instead of ban-on-first-line.
- New log sources: `auth` (sshd, OPNsense web GUI, PAM) and `http` (nginx,
  Apache, Caddy JSON and HAProxy `httplog`, plain or syslog-wrapped).
- Password-spray detection: many usernames from one source, and one username
  failing from many sources (distributed spray, retroactive bans).
- Fan-out detection: one source probing 12 or more destination ports or
  hosts within 60 s.
- HTTP abuse: 401/403/429 bursts, 404 enumeration, request velocity, and
  automation user agents as a weak hint (never enough on its own).
- Rotation resistance: IPv6 scored per `/64`; hostile hosts inside one IPv4
  `/24` or IPv6 `/48` escalate to a prefix ban (strong evidence only, never
  overlapping your whitelist, capped at 24 h).
- Optional offline ASN map: ASNs under attack pressure, or on your watch list,
  ban on half the evidence. ASNs are never banned wholesale.
- Spoof-flood isolation: spoofable-only state lives in its own memory pool, so
  a flood cannot evict a real attacker's partial score.

### Operations
- `enforce.mode = "pfctl"`: atomic `pfctl -T replace` plus state kill, using a
  fixed argument list (no shell) with every address re-validated.
- Bans restored and pushed to pf at start-up (no unblock gap after reboot).
- `--check` validates the config and probes every log source, reporting how
  many lines it can actually parse. Exit code 3 if a source is missing or
  unrecognised.
- Live source health: an ALERT when a source produces lines but nothing
  parses, so a silently dead source is caught within an hour.
- `--status`, `--unban IP_OR_CIDR` (safe while the daemon runs), `--version`.
- Strict config validation: unknown keys (including inside `enforce` and
  `sources`), wrong types, bad paths, bad CIDRs and a missing `asn_db` are
  refused with exit code 2. The installer and the rc.d script both stop on
  exit 2.
- Hardened file handling: state files 0600, `O_NOFOLLOW`, umask 027.
- `deploy/install-opnsense.sh`: tested install and v1 to v2 upgrade (runs the
  test suite on the box first, keeps your config and bans, backs up v1).
- `deploy/uninstall-opnsense.sh`.

### Testing
- 113 unit tests (v1: 18), 17 barrage release gates, a 20-step daemon lifecycle check.
- `simulate_artex.py`: adaptive ARTEX barrage simulation with 10 release gates.
- `fuzz_parsers.py`: 300,000-line mutation fuzzer.
- `simulate.py`: the v1 200,000-event safety simulation, still passing.

### Compatibility
- v1 configs load unchanged (enforcement stays `file` until you opt in).
- v1 ban tables load unchanged.
- `parse_line()` keeps its v1 signature. Suricata severity-1 TCP alerts now
  score 3.0 (ban on one alert) instead of 2.0.

## [1.0.0] - 2026-11-19
- Initial release: decoy, Suricata and firewall parsers; progressive ban
  table; self-trimming ring log; atomic blocklist for a URL-table alias.
