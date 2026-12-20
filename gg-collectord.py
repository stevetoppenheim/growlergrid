#!/usr/bin/env python3
"""
gg-collectord -- the GrowlerGrid collector daemon (v2.0.0).

Reads a small JSON config, tails log sources (decoy/tarpit, Suricata EVE,
OPNsense filterlog, auth logs, web/API access logs), runs the GrowlerGrid
engine, and writes:
  * an atomic blocklist file
  * (enforce.mode = "pfctl") the same list pushed into a pf table, plus a
    state kill for every new ban, within ~poll_interval seconds
  * a self-trimming ring log of decisions and alerts

Stdlib only. No outbound sockets. Handles log rotation by inode. Persists
tail offsets and ban state so restarts never re-ban history or unblock
anyone. Long-lived daemon, or --once for cron/testing, or --check to
validate a config and exit.

Usage:
  gg-collectord.py --config /usr/local/etc/growlergrid/config.json
  gg-collectord.py --config CONFIG --once
  gg-collectord.py --config CONFIG --check
  gg-collectord.py --version
"""
from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import time
from typing import Dict, List

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import growlergrid as gg  # noqa: E402

DEFAULT_CONFIG = {
    "blocklist_path": "/usr/local/etc/growlergrid/blocklist.txt",
    "ring_path": "/var/log/growlergrid/decisions.log",
    "ring_max_bytes": 5 * 1024 * 1024,
    "state_path": "/var/db/growlergrid/offsets.json",
    "table_path": "/var/db/growlergrid/bantable.json",
    "whitelist": [],
    "tiers": list(gg.DEFAULT_TIERS),
    "max_horizon": 30 * 24 * 60 * 60,
    "forget_after": 30 * 24 * 60 * 60,
    "max_rows": 200_000,
    "flush_interval": 30,
    "poll_interval": 1,
    "max_lines_per_poll": 50_000,
    "health_interval": 3600,
    "read_existing": False,           # False: a NEW source starts at end-of-file
    "asn_db": "",
    "policy": {},
    "enforce": {
        "mode": "file",                 # "file" (alias reads the file) or "pfctl"
        "table": "GrowlerGrid_Block",
        "pfctl_path": "/sbin/pfctl",
        "kill_states": True,
    },
    "sources": [],
}

VALID_SOURCES = set(gg.DEFAULT_PARSERS)
# Text an auth log of the right kind contains even when no login has failed yet
AUTH_MARKERS = ("sshd", "Web GUI", "webgui", "authentication", "pam", "login", "audit")
_PATH_KEYS = ("blocklist_path", "ring_path", "state_path", "table_path")


class ConfigError(ValueError):
    pass


def load_config(path: str) -> Dict:
    cfg = json.loads(json.dumps(DEFAULT_CONFIG))
    if path:
        with open(path, "r", encoding="utf-8") as fh:
            user = json.load(fh)
        if not isinstance(user, dict):
            raise ConfigError("config root must be a JSON object")
        unknown = set(user) - set(DEFAULT_CONFIG) - {"_comment"}
        if unknown:
            raise ConfigError("unknown config keys: %s" % ", ".join(sorted(unknown)))
        if not isinstance(user.get("enforce", {}), dict):
            raise ConfigError("enforce must be an object")
        bad = set(user.get("enforce", {})) - set(DEFAULT_CONFIG["enforce"])
        if bad:
            raise ConfigError("unknown enforce keys: %s" % ", ".join(sorted(bad)))
        enforce = dict(cfg["enforce"])
        enforce.update(user.get("enforce") or {})
        cfg.update(user)
        cfg["enforce"] = enforce
    try:
        validate_config(cfg)
    except ConfigError:
        raise
    except Exception as exc:                  # wrong types etc. -> one clear error
        raise ConfigError("invalid config: %s" % exc) from exc
    return cfg


def validate_config(cfg: Dict) -> None:
    for k in _PATH_KEYS:
        if not isinstance(cfg[k], str) or not os.path.isabs(cfg[k]):
            raise ConfigError("%s must be an absolute path" % k)
    if not isinstance(cfg["sources"], list):
        raise ConfigError("sources must be a list")
    for s in cfg["sources"]:
        if not isinstance(s, dict) or "path" not in s or "source" not in s:
            raise ConfigError("each source needs 'path' and 'source'")
        extra = set(s) - {"path", "source"}
        if extra:
            raise ConfigError("unknown source keys: %s" % ", ".join(sorted(extra)))
        if not isinstance(s["path"], str) or not isinstance(s["source"], str):
            raise ConfigError("source path and type must be strings")
        if s["source"] not in VALID_SOURCES:
            raise ConfigError("unknown source type %r (valid: %s)"
                              % (s["source"], ", ".join(sorted(VALID_SOURCES))))
        if not os.path.isabs(s["path"]):
            raise ConfigError("source path must be absolute: %s" % s["path"])
    e = cfg["enforce"]
    if not isinstance(e.get("kill_states", True), bool):
        raise ConfigError("enforce.kill_states must be true or false")
    if not isinstance(cfg.get("read_existing"), bool):
        raise ConfigError("read_existing must be true or false")
    if not isinstance(cfg.get("whitelist"), list) or not all(isinstance(x, str) for x in cfg["whitelist"]):
        raise ConfigError("whitelist must be a list of CIDR strings")
    if not isinstance(cfg.get("policy"), dict):
        raise ConfigError("policy must be an object")
    if cfg.get("asn_db"):
        if not isinstance(cfg["asn_db"], str) or not os.path.isfile(cfg["asn_db"]):
            raise ConfigError("asn_db file not found: %s" % cfg["asn_db"])
        if gg.AsnMap.load(cfg["asn_db"]).rows == 0:
            raise ConfigError("asn_db has no usable rows: %s" % cfg["asn_db"])
    if e.get("mode") not in ("file", "pfctl"):
        raise ConfigError("enforce.mode must be 'file' or 'pfctl'")
    if e.get("mode") == "pfctl":
        gg.PfEnforcer(table=e.get("table", ""), pfctl=e.get("pfctl_path", ""),
                      runner=lambda *a, **k: None)   # validates name + path
    for k in ("poll_interval", "flush_interval", "max_lines_per_poll", "ring_max_bytes",
              "health_interval"):
        if not isinstance(cfg[k], (int, float)) or cfg[k] <= 0:
            raise ConfigError("%s must be a positive number" % k)
    gg.BanTable(tiers=cfg["tiers"], max_horizon=cfg["max_horizon"],
                forget_after=cfg["forget_after"], max_rows=cfg["max_rows"])
    gg.Policy.from_dict(cfg["policy"])
    wl = gg.Whitelist(extra_cidrs=cfg["whitelist"])
    if wl.rejected:
        raise ConfigError("invalid whitelist entries: %s" % ", ".join(wl.rejected))


class Tailer:
    """Follows a file by (inode, offset), surviving rotation and restarts."""

    def __init__(self, path: str, source: str, inode: int = 0, offset: int = 0):
        self.path = path
        self.source = source
        self.inode = inode
        self.offset = offset
        self.lines = 0          # lines read since the last health report
        self.parsed = 0         # of those, lines the parser recognised
        self.missing = False
        self.saw_filterlog = False
        self.saw_auth_marker = False
        self.stale = 0

    def read_new(self, limit: int = 50_000):
        try:
            st = os.stat(self.path)
        except OSError:
            self.missing = True
            return
        self.missing = False
        if st.st_ino != self.inode:
            self.inode = st.st_ino
            self.offset = 0
        if st.st_size < self.offset:
            self.offset = 0
        if st.st_size == self.offset:
            return
        n = 0
        with open(self.path, "rb") as fh:
            fh.seek(self.offset)
            while n < limit:
                raw = fh.readline(gg.MAX_LINE_BYTES + 1)
                if not raw:
                    break
                if not raw.endswith(b"\n"):
                    if len(raw) > gg.MAX_LINE_BYTES:
                        # Over-long line: skip to its end without buffering it.
                        while raw and not raw.endswith(b"\n"):
                            raw = fh.readline(gg.MAX_LINE_BYTES + 1)
                        self.offset = fh.tell()
                        continue
                    break          # partial trailing line: next poll
                self.offset = fh.tell()
                n += 1
                yield raw.decode("utf-8", "replace").rstrip("\r\n")


def probe_source(path: str, source: str, max_bytes: int = 256 * 1024):
    """Read the tail of a log and report how many lines the parser recognises."""
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as fh:
            fh.seek(max(0, size - max_bytes))
            data = fh.read()
    except OSError as exc:
        return {"status": "MISSING", "detail": str(exc), "lines": 0, "parsed": 0}
    lines = data.decode("utf-8", "replace").splitlines()[1:] if size > max_bytes else \
        data.decode("utf-8", "replace").splitlines()
    lines = [l for l in lines if l.strip()]
    parsed = sum(1 for l in lines if gg.parse_event(l, source) is not None)
    if not lines:
        status = "EMPTY"
    elif parsed == 0 and source == "auth" and any(m in l for l in lines for m in AUTH_MARKERS):
        status = "NO-EVENTS"     # a real login log with no failures yet is fine
    elif parsed == 0 and source == "firewall" and any("filterlog" in l for l in lines):
        status = "NO-BLOCKS"     # real filterlog, just no inbound blocks in the sample
    elif parsed == 0 and len(lines) >= 20:
        status = "NO-MATCH"
    else:
        status = "OK"
    return {"status": status, "lines": len(lines), "parsed": parsed, "detail": ""}


def health_report(col: gg.Collector, tailers: List[Tailer], now: float) -> None:
    """Log per-source health; ALERT on a source that reads but never parses.

    v1 lesson: a log source whose format does not match is silent. This makes
    a dead source loud within one health interval.
    """
    for t in tailers:
        if t.missing:
            col._alert(now, "source missing: %s (%s)" % (t.path, t.source))
        elif t.lines >= 200 and t.parsed == 0 and not \
                (t.source == "firewall" and t.saw_filterlog) and not \
                (t.source == "auth" and t.saw_auth_marker):
            col._alert(now, "source %s (%s): %d lines, 0 recognised - wrong format or "
                       "wrong source type?" % (t.path, t.source, t.lines))
        if t.parsed >= 20 and t.stale * 2 >= t.parsed:
            col._alert(now, "source %s (%s): %d of %d recognised lines were older than the "
                       "scoring window and ignored - check that this source's clock is in "
                       "sync (NTP)" % (t.path, t.source, t.stale, t.parsed))
        col._log(now, "HEALTH %s src=%s lines=%d recognised=%d stale=%d"
                 % (t.path, t.source, t.lines, t.parsed, t.stale))
        t.lines = t.parsed = t.stale = 0
    col._log(now, "HEALTH engine bans=%d prefix_bans=%d suppressed=%d stale=%d breaker=%d tracked=%d "
             "active=%d pf_errors=%d" % (col.bans, col.prefix_bans, col.suppressed, col.stale,
                                          col.breaker_trips, col.tracked(),
                                          col.table.active_count(now),
                                          col.enforcer.errors if col.enforcer else 0))


def unban_path(cfg: Dict) -> str:
    return os.path.join(os.path.dirname(cfg["table_path"]), "unban.requests")


def request_unban(cfg: Dict, target: str) -> int:
    """Queue an unban for the running daemon (or the next start)."""
    t = target.strip()
    if gg._key_net(t) is None:
        print("not an IP or CIDR: %r" % target, file=sys.stderr)
        return 2
    ensure_dirs(cfg)
    fd = os.open(unban_path(cfg), os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as fh:
        fh.write(t + "\n")
    print("unban queued for %s (applied by the daemon within poll_interval)" % t)
    return 0


def apply_unbans(cfg: Dict, col: gg.Collector, now: float) -> None:
    p = unban_path(cfg)
    work = p + ".work"
    if not os.path.exists(p) and not os.path.exists(work):
        return
    targets = []
    try:
        if not os.path.exists(work):             # a leftover .work is processed first
            os.replace(p, work)                  # atomic hand-off
            time.sleep(0.05)                     # let an in-flight append land
        with open(work, "r", encoding="utf-8", errors="replace") as fh:
            targets = [l.strip() for l in fh.read(1 << 20).splitlines() if l.strip()]
        os.unlink(work)
    except OSError:
        return
    for t in targets[:10000]:
        if not col.unban(t, now):
            col._log(now, "UNBAN-NOOP %s" % gg._safe(t, 64))


def print_status(cfg: Dict) -> int:
    col = build_collector(cfg)
    now = time.time()
    load_table(cfg["table_path"], col, now=now)
    act = col.table.active(now)
    print("GrowlerGrid %s  enforce=%s  active bans=%d  remembered offenders=%d"
          % (gg.__version__, cfg["enforce"]["mode"], len(act), len(col.table)))
    for b in sorted(act, key=lambda b: b.expires_at, reverse=True)[:25]:
        print("  %-24s off=%-3d expires in %6.0f min  %s"
              % (b.ip, b.offenses, (b.expires_at - now) / 60, b.reason))
    try:
        with open(cfg["ring_path"], "r", encoding="utf-8", errors="replace") as fh:
            tail = fh.read().splitlines()[-400:]
        health = [l for l in tail if " HEALTH " in l][-(len(cfg["sources"]) + 1):]
        alerts = [l for l in tail if " ALERT " in l][-5:]
        if health:
            print("latest health:")
            for l in health:
                print("  " + l)
        if alerts:
            print("recent alerts:")
            for l in alerts:
                print("  " + l)
    except OSError:
        pass
    return 0


def print_report(cfg: Dict, fmt: str, hours: float) -> int:
    """Document and share what GrowlerGrid caught (see growlergrid.build_report)."""
    if not (0 <= hours <= 24 * 365) or hours != hours:
        print("--hours must be between 0 and 8760", file=sys.stderr)
        return 2
    now = time.time()
    since = now - hours * 3600 if hours else 0.0
    try:
        with open(cfg["ring_path"], "r", encoding="utf-8", errors="replace") as fh:
            wl = gg.Whitelist(extra_cidrs=cfg["whitelist"])
            rep = gg.build_report(fh, now=now, since=since,
                                  exclude=lambda k: not gg._key_is_bannable(k, wl))
    except OSError as exc:
        print("cannot read decision log %s: %s" % (cfg["ring_path"], exc), file=sys.stderr)
        return 1
    sys.stdout.write(gg.format_report(rep, fmt))
    return 0


def build_collector(cfg: Dict) -> gg.Collector:
    table = gg.BanTable(tiers=cfg["tiers"], max_horizon=cfg["max_horizon"],
                        forget_after=cfg["forget_after"], max_rows=cfg["max_rows"])
    wl = gg.Whitelist(extra_cidrs=cfg["whitelist"])
    em = gg.BlocklistEmitter(cfg["blocklist_path"])
    ring = gg.RingLog(cfg["ring_path"], max_bytes=cfg["ring_max_bytes"])
    policy = gg.Policy.from_dict(cfg["policy"])
    asn = gg.AsnMap.load(cfg["asn_db"]) if cfg.get("asn_db") else None
    enforcer = None
    e = cfg["enforce"]
    if e.get("mode") == "pfctl":
        enforcer = gg.PfEnforcer(table=e["table"], pfctl=e["pfctl_path"],
                                 kill_states=bool(e.get("kill_states", True)))
    return gg.Collector(table, wl, em, ring, policy=policy, asn=asn, enforcer=enforcer)


def ensure_dirs(cfg: Dict) -> None:
    for key in _PATH_KEYS:
        d = os.path.dirname(cfg[key]) or "."
        os.makedirs(d, mode=0o750, exist_ok=True)


def _atomic_json_dump(path: str, obj) -> None:
    d = os.path.dirname(path) or "."
    tmp = os.path.join(d, "." + os.path.basename(path) + ".tmp")
    try:
        os.unlink(tmp)
    except OSError:
        pass
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(obj, fh)
    os.replace(tmp, path)


def save_table(path: str, col: gg.Collector) -> None:
    _atomic_json_dump(path, col.table.to_dict())


def _key_ok(col: gg.Collector):
    def ok(key: str) -> bool:
        return gg._key_is_bannable(key, col.whitelist)
    return ok


def load_table(path: str, col: gg.Collector, now: float) -> None:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except FileNotFoundError:
        return
    except (OSError, ValueError, RecursionError) as exc:
        # Keep the damaged file for inspection instead of silently overwriting it.
        bak = "%s.corrupt-%d" % (path, int(now))
        try:
            os.replace(path, bak)
        except OSError:
            bak = "(could not move)"
        col._alert(now, "ban table unreadable (%s); started empty, saved as %s"
                   % (gg._safe(str(exc), 80), bak))
        return
    col.table.load_dict(data, now=now, key_filter=_key_ok(col))


def load_offsets(path: str) -> Dict:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_offsets(path: str, tailers: List[Tailer]) -> None:
    data = {t.path: {"inode": t.inode, "offset": t.offset} for t in tailers}
    _atomic_json_dump(path, data)


def make_tailers(cfg: Dict) -> List[Tailer]:
    saved = load_offsets(cfg["state_path"])
    tailers = []
    for s in cfg["sources"]:
        prev = saved.get(s["path"]) if isinstance(saved.get(s["path"]), dict) else None
        if prev is None and not cfg.get("read_existing"):
            # A source we have never read starts at end-of-file: today's history
            # is not replayed as if it all happened now.
            try:
                st = os.stat(s["path"])
                inode, offset = st.st_ino, st.st_size
            except OSError:
                inode, offset = 0, 0     # appears later: read it from the start
        else:
            prev = prev or {}
            try:
                inode, offset = int(prev.get("inode", 0)), int(prev.get("offset", 0))
            except (TypeError, ValueError):
                inode, offset = 0, 0
        tailers.append(Tailer(s["path"], s["source"], inode=inode, offset=max(0, offset)))
    return tailers


def run(cfg: Dict, once: bool = False) -> None:
    os.umask(0o027)
    ensure_dirs(cfg)
    col = build_collector(cfg)
    tailers = make_tailers(cfg)
    now = time.time()
    load_table(cfg["table_path"], col, now=now)
    # Push the restored bans immediately: after a reboot the pf table starts
    # empty, so this closes the unblock gap before any new log line is read.
    col.force_sync(now)
    col._log(now, "START GrowlerGrid %s active=%d mode=%s"
             % (gg.__version__, col.table.active_count(now), cfg["enforce"]["mode"]))

    stop = {"flag": False}

    def _handler(signum, frame):
        stop["flag"] = True
    signal.signal(signal.SIGTERM, _handler)
    signal.signal(signal.SIGINT, _handler)

    def persist(t):
        col.flush(now=t)
        save_offsets(cfg["state_path"], tailers)
        save_table(cfg["table_path"], col)

    last_flush = now
    last_health = now
    limit = int(cfg["max_lines_per_poll"])
    for t in tailers:
        if not os.path.exists(t.path):
            col._alert(now, "source missing at start: %s (%s)" % (t.path, t.source))
    while True:
        now = time.time()
        apply_unbans(cfg, col, now)
        for t in tailers:
            before = col.parsed_by_source.get(t.source, 0)
            sbefore = col.stale_by_source.get(t.source, 0)
            for line in t.read_new(limit):
                t.lines += 1
                if t.source == "firewall" and not t.saw_filterlog and "filterlog" in line:
                    t.saw_filterlog = True
                elif t.source == "auth" and not t.saw_auth_marker and any(m in line for m in AUTH_MARKERS):
                    t.saw_auth_marker = True
                col.ingest(line, t.source, now=now)
            t.parsed += col.parsed_by_source.get(t.source, 0) - before
            t.stale += col.stale_by_source.get(t.source, 0) - sbefore
        if now - last_health >= cfg["health_interval"]:
            health_report(col, tailers, now)
            last_health = now
        # A new ban is enforced on this pass (seconds), not on a timer.
        if once or col.dirty or now - last_flush >= cfg["flush_interval"]:
            persist(now)
            last_flush = now
        if once or stop["flag"]:
            if stop["flag"] and not once:
                persist(time.time())
                col._log(time.time(), "STOP")
            break
        time.sleep(cfg["poll_interval"])


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="GrowlerGrid collector daemon")
    ap.add_argument("--config", default="", help="path to config.json")
    ap.add_argument("--once", action="store_true", help="single pass then exit")
    ap.add_argument("--check", action="store_true", help="validate config, probe sources, exit")
    ap.add_argument("--status", action="store_true", help="show active bans and exit")
    ap.add_argument("--unban", metavar="IP_OR_CIDR",
                    help="queue an unban for the daemon (an IP also lifts its covering /24 or /48 prefix ban)")
    ap.add_argument("--report", action="store_true",
                    help="summarise attackers from the decision log and exit")
    ap.add_argument("--format", default="text",
                    choices=("text", "json", "csv", "abuseipdb", "crowdsec", "list"),
                    help="report format (abuseipdb/crowdsec/list contain high-confidence attackers only)")
    ap.add_argument("--hours", type=float, default=0.0,
                    help="report only the last N hours (default: the whole log)")
    ap.add_argument("--version", action="version", version="GrowlerGrid " + gg.__version__)
    args = ap.parse_args(argv)
    try:
        cfg = load_config(args.config)
    except Exception as exc:                     # noqa: BLE001 - any bad config is exit 2
        print("config error: %s" % exc, file=sys.stderr)
        return 2
    if args.unban:
        return request_unban(cfg, args.unban)
    if args.status:
        return print_status(cfg)
    if args.report:
        return print_report(cfg, args.format, args.hours)
    if args.check:
        print("config OK (GrowlerGrid %s, %d sources, enforce=%s)"
              % (gg.__version__, len(cfg["sources"]), cfg["enforce"]["mode"]))
        problems = 0
        for s in cfg["sources"]:
            r = probe_source(s["path"], s["source"])
            print("  %-9s %-8s %6d lines %6d recognised  %s"
                  % (r["status"], s["source"], r["lines"], r["parsed"], s["path"]))
            if r["status"] in ("MISSING", "NO-MATCH"):
                problems += 1
        if problems:
            print("WARNING: %d source(s) missing or unrecognised. Fix the path/type or remove "
                  "them; GrowlerGrid cannot see attacks in a source it cannot read." % problems)
            return 3
        return 0
    run(cfg, once=args.once)
    return 0


if __name__ == "__main__":
    sys.exit(main())
