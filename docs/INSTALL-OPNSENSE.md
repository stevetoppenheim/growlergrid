# Install or upgrade GrowlerGrid 2.0.0 on OPNsense

This guide takes you from the release zip to a running, ARTEX-hardened
GrowlerGrid, then shows how to prove it works. Budget about 30 minutes.
Every step lists what you should see.

GrowlerGrid starts each new log source at its current end, so on first start
it reacts to new activity only; it never replays old history.

GrowlerGrid assumes the base recipe is in place (Suricata in IDS mode and,
optionally, CrowdSec and an isolated decoy host); see [DESIGN.md](../DESIGN.md)
for that build. GrowlerGrid works with whichever of those sources you have.

---

## Part 0 - Before you start

1. **Back up your config.** System → Configuration → Backups → **Download configuration**.
   *You should see:* a `config-*.xml` file downloaded.
2. **Have shell access.** Either System → Settings → Administration → Secure
   Shell (enable, permit root login with a key), or the console menu option
   **8) Shell**.
3. **Know your own public IPs.** Note your office, VPN and monitoring addresses,
   plus your upstream DNS and NTP servers. They go in the whitelist so
   GrowlerGrid can never ban them.

---

## Part 1 - Copy the release and run the installer

From your PC:

```
scp growlergrid-2.0.0.zip root@<firewall-ip>:/root/
```

On the firewall shell:

```
cd /root
unzip growlergrid-2.0.0.zip
cd growlergrid-2.0.0
sh deploy/install-opnsense.sh
```

*You should see:* `GrowlerGrid 2.0.0 installer`, the test suite passing
(`OK`), files installed, then the `--check` table. On a new install it ends
with **NEXT STEPS**; on an upgrade it restarts the service and prints
**UPGRADE NOTES**.

The installer refuses to install if the tests fail on your box. It never
touches your firewall rules.

> Upgrading from v1? The installer keeps your `config.json` and ban table,
> backs up the v1 files as `*.bak-1.x`, and keeps the v1 behaviour (file mode)
> until you switch to pfctl mode in Part 3.

---

## Part 2 - The alias and two floating rules (GUI)

**2.1 Alias.** Firewall → Aliases → **+**
- Name: `GrowlerGrid_Block`
- Type: **External (advanced)** (GrowlerGrid loads it directly with pfctl)
- Description: `GrowlerGrid bans`

Save, then **Apply**.
*You should see:* the alias listed with type External.

> v1 users: your alias was a URL Table. Edit it and change the type to
> External (advanced). If your OPNsense version won't let you change the type,
> create the new alias, point both rules at it, then delete the old one.

**2.2 Inbound block rule.** Firewall → Rules → **Floating** → **+**
- Action: **Block**; Quick: **checked**
- Interface: **WAN** (and any other internet-facing interface)
- Direction: **in**; TCP/IP Version: **IPv4+IPv6**; Protocol: **any**
- Source: `GrowlerGrid_Block`; Destination: any
- Log: **unchecked**. Logging this rule would feed every dropped packet back
  into the firewall log for no benefit.
- Description: `GrowlerGrid - drop banned sources`

Save, drag it to the **top** of the floating rules, then **Apply**.

**2.3 Outbound callback rule.** Floating → **+** again
- Action: **Block**; Quick: **checked**; Interface: **WAN**
- Direction: **out**; TCP/IP Version: **IPv4+IPv6**
- Source: any; Destination: `GrowlerGrid_Block`
- Description: `GrowlerGrid - no callbacks to banned hosts`

Save, then **Apply**.
*Why:* if something inside your network was already compromised, it cannot
call back to, or send data to, an address GrowlerGrid has banned.

**2.4 Make sure blocked packets are logged** (this feeds the `firewall`
source). Firewall → Settings → Logging: leave **Log packets that are blocked
by the default rule** enabled.

---

## Part 3 - Edit the config

```
vi /usr/local/etc/growlergrid/config.json
```

1. **`whitelist`**: replace `203.0.113.0/24` with your own public admin, VPN
   and monitoring IPs or CIDRs, plus every outside server you depend on: your
   upstream DNS and NTP servers and your VPN peers. Packets are easy to forge,
   and a forged scan "from" an unlisted server can earn that server a short
   (at most 1-hour) ban. Private ranges are always protected; you don't need
   to list them.
2. **`enforce`**: keep `"mode": "pfctl"` (recommended). It enforces new bans
   within about a second and cuts the attacker's existing connections.
   `"file"` is the v1 behaviour (a URL Table alias reads the file on its own
   schedule).
3. **`sources`**: keep the ones you have, delete the rest.

| Source type | Usual OPNsense path | Notes |
| --- | --- | --- |
| `firewall` | `/var/log/filter/latest.log` | Needs default-block logging (Part 2.4) |
| `suricata` | `/var/log/suricata/eve.json` | Needs Suricata running with EVE output |
| `auth` | `/var/log/audit/latest.log` | Web GUI logins. To find where sshd failures land, run `grep -l -e "Failed password" -e "authentication error" /var/log/*/latest.log` |
| `http` | `/var/log/haproxy/latest.log` | Only if you run the HAProxy (or nginx) plugin |

**Tip for `http`:** capture the User-Agent (HAProxy: *Capture request header* `User-Agent`; nginx/Apache combined format already logs it). Without it GrowlerGrid can't tell a scripted attacker from a browser, so web errors alone earn only 15-minute bans.
| `decoy` | `/var/log/growlergrid/decoy.log` | One `<epoch> <ip>` line per decoy hit; see DESIGN.md Option 2 |

4. **Check it** (repeat until it's clean):

```
/usr/local/sbin/gg-collectord.py --config /usr/local/etc/growlergrid/config.json --check
```

*You should see:* `config OK` and one row per source. The statuses mean:

| Status | Meaning | Action |
| --- | --- | --- |
| `OK` | Lines found and recognised | None |
| `EMPTY` | File exists but is empty so far | None, if the source is just quiet |
| `NO-EVENTS` | A real login log with no failed logins yet | None |
| `NO-BLOCKS` | A real filterlog with no inbound blocks in the sample | None; check Part 2.4 if it stays that way |
| `MISSING` | No file at that path | Fix the path, or remove the source |
| `NO-MATCH` | The file's lines are not that source type | Fix it: GrowlerGrid would be blind to this source |

`--check` exits 0 when every source is fine, 3 when one is `MISSING` or
`NO-MATCH`, and 2 when the config itself is invalid. The service refuses to
start on 2.

---

## Part 4 - Start and verify

```
service gg-collectord start
service gg-collectord status
/usr/local/sbin/gg-collectord.py --config /usr/local/etc/growlergrid/config.json --status
tail -f /var/log/growlergrid/decisions.log
```

*You should see:* `gg_collectord is running`, then a `START GrowlerGrid 2.0.0`
line in the log. Within minutes on an internet-facing box you will see
`BAN ...` lines with the evidence (`decoy`, `authfail`, `fanout:N`,
`dist-spray`, `prefix:N-hosts`...).

Confirm the bans are in pf:

```
pfctl -t GrowlerGrid_Block -T show | head
```

**Live test (optional).** Use a public address you control that is **not** in
your whitelist, such as a phone on mobile data. From it, touch the decoy, or
fail an SSH login to the firewall 3 times. Within a couple of seconds:
- the address appears in `pfctl -t GrowlerGrid_Block -T show`;
- the phone's connection drops.

Then release it:

```
/usr/local/sbin/gg-collectord.py --config /usr/local/etc/growlergrid/config.json --unban <phone-ip>
```

---

## Part 5 - Tuning for ARTEX-style pressure (optional)

The defaults are the ones that passed the ARTEX barrage gates with zero false
bans (see [ARTEX-ASSESSMENT.md](ARTEX-ASSESSMENT.md)). Adjust in `"policy"`
only if you need to:

| Key | Default | Effect |
| --- | --- | --- |
| `ban_threshold` | 3.0 | Evidence needed in `score_window` (600 s). Decoy hit = 3, sev-1 alert on an established session = 3, failed login = 1, 401/403 = 1, 404 = 0.25, blocked packet = 0.5 (packets and no-session alerts ban only through fan-out) |
| `fanout_threshold` | 12 | Distinct ports/hosts in 60 s that count as a scan |
| `http_rate_threshold` | 600 | Requests per 60 s from one source. Raise it for heavy API clients, or whitelist them |
| `dist_spray_sources` | 5 | Sources failing the same username within `dist_spray_window` (3600 s) = distributed spray |
| `spray_lockdown` | true | While a username is under an active spray (5+ sources failing it within an hour), a new source failing it is banned on its first failure, for exactly 15 min (a source's 3rd such ban within 6 h escalates). Set to false to require a second failure |
| `lockdown_repeat_bans` / `lockdown_repeat_window` | 3 / 21600 | A source's 3rd lockdown ban within 6 h escalates normally |
| `browser_repeat_bans` / `browser_repeat_window` | 8 / 86400 | From a source's 8th browser-only ban within 24 h its bans grow, up to 1 h, never a prefix ban |
| `breaker_override_max` | 20 | Per minute, how many sources that keep scanning may still be banned while the spoof circuit breaker is open |
| `prefix_min_hosts` | 4 | Strongly-evidenced hostile hosts in one /24 (v4) or /48 (v6) before the prefix is banned |
| `weak_max_ban` | 3600 | Longest ban allowed on spoofable evidence alone (only reached through fan-out) |
| `breaker_max_weak_bans` | 200 | Spoofable-evidence bans allowed per 60 s |
| `asn_watch` | `[]` | ASNs that always ban on half the evidence (needs `asn_db`) |

**Optional ASN map.** Download `ip2asn-combined.tsv` from iptoasn.com on your
PC, copy it to the firewall, and set `"asn_db": "/usr/local/etc/growlergrid/ip2asn-combined.tsv"`.
GrowlerGrid never downloads anything itself.

---

## Part 6 - Day 2

- **Health:** every hour the log gets a `HEALTH` line per source. An `ALERT`
  appears if a source goes missing or stops being recognised.
- **Unban:** `gg-collectord.py --config ... --unban <ip-or-cidr>`. This is safe
  while the daemon runs.
- **Attacker report:** `gg-collectord.py --config ... --report` prints who
  attacked you, how, and which ones behaved like AI agents (ARTEX-style).
  Add `--hours 24` for the last day and `--format csv|json` for your records.
  The decision log is a fixed-size ring, so keep history with a daily cron
  job (System > Settings > Cron, or `crontab -e` as root):

  ```
  5 0 * * * /usr/local/bin/python3 /usr/local/sbin/gg-collectord.py --config /usr/local/etc/growlergrid/config.json --report --hours 24 --format csv > /var/log/growlergrid/report-$(date +\%F).csv
  ```

  *You should see:* a CSV per day with one row per attacker.
- **Share attackers (optional):**
  - AbuseIPDB: `--report --hours 24 --format abuseipdb > abuse.csv`, then
    upload it at abuseipdb.com/bulk-report (or POST it to their
    `bulk-report` API with your key).
  - CrowdSec (local, or to feed other machines):
    `--report --format crowdsec > gg.csv` then `cscli decisions import -i gg.csv`.
  - Only attackers that kept failing logins after being banned (5+ bans in
    24 hours on 2+ usernames, see SECURITY.md) are included. Decoy touches,
    IDS alerts and web evidence stay in your local report.
  - Keep SSH and the web GUI off the WAN, and whitelist partners whose
    services log in to your box (SFTP/SSH backup or deploy connectors).
    Nothing is reported automatically: review the file before you upload
    it, because you are the one reporting.
  - Never publish or link your decoy's address anywhere (web pages, mail,
    DNS names): scanners that follow links would touch it.
- **After a major OPNsense upgrade:** re-run `sh deploy/install-opnsense.sh`
  from the release folder. Your config and bans are kept.
- **Uninstall:** `sh deploy/uninstall-opnsense.sh` (add `--purge` to delete
  config, state and logs). Then delete the two floating rules and the alias.

## Troubleshooting

| Symptom | Likely cause | Fix |
| --- | --- | --- |
| `--check` shows `NO-MATCH` for `firewall` | Path is not the filterlog file | Use `/var/log/filter/latest.log` |
| `--check` shows `NO-MATCH` for `auth` | sshd/GUI failures are in another log | Find it with the `grep -l` command in Part 3 |
| Bans in the log but not in `pfctl -T show` | Alias missing or not External, or mode is `file` | Part 2.1; set `"mode": "pfctl"`; look for `pfctl table sync failed` ALERTs |
| Service won't start | Invalid config | Run `--check`; it names the bad key |
| A legitimate client got banned | Heavy client hitting a threshold | `--unban` it, then whitelist it or raise the matching threshold |
| `ALERT breaker open` | Spoofed-packet flood | Spoofable bans are being limited by design. While it stays open, a scanner that shows ONLY blocked packets is banned after about 3 minutes of sustained scanning instead of on its first burst. Decoy, login, web and exploit evidence are unaffected |
| `ALERT ... older than the scoring window` | That source's clock is behind | Fix NTP on the sending host; old lines are ignored, so the source is effectively blind until then |
| `ALERT distributed spray on user X` | Many sources failing one username | Expected during an attack. While it lasts, new sources failing X are banned on the first failure; whitelist your users' known networks if they need slack |
