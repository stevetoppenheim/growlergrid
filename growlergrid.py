#!/usr/bin/env python3
"""
GrowlerGrid engine -- the reactive core of the OPNsense
"detect -> deny -> attribute -> share" recipe.

Version 2.0.0 ("ARTEX-hardened"). See CHANGELOG.md and docs/ARTEX-ASSESSMENT.md.

Design goals
  * stdlib only        -> runs on OPNsense base Python 3, nothing to maintain
  * fail-closed        -> a whitelisted, private or non-global address can NEVER
                          be banned, even on malformed or hostile input
  * evidence-scored    -> bans come from a sliding-window score, so one
                          spoofable packet never bans anyone, while one decoy
                          touch, one high-severity TCP alert or a short burst of
                          failed logins does
  * remembers repeat   -> offence history outlives the ban, so an agent that
    offenders             waits out a ban comes back to a longer one
  * defeats rotation   -> IPv6 is scored per /64; repeated hostile hosts inside
                          one IPv4 /24 or IPv6 /48 escalate to a prefix ban
  * bounded            -> every in-memory structure and the emitted list are
                          capped; a flood degrades gracefully, never unbounded
  * self-maintaining   -> byte-capped ring log, decaying tables, no cron
  * atomic output      -> the blocklist is swapped in with os.replace
  * no outbound network-> this module never opens a socket. The optional pf
                          enforcer runs the LOCAL pfctl binary with a fixed,
                          validated argument list (never a shell)

This file is dependency-free and side-effect-free on import so it can be
unit-tested in isolation.
"""
from __future__ import annotations

import bisect
import collections
import csv
import io
import datetime
import functools
import hashlib
import ipaddress
import json
import os
import re
import subprocess
import tempfile
from dataclasses import dataclass, field
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

__version__ = "2.0.0"

__all__ = [
    "__version__",
    "BanTier", "BanRecord", "BanTable", "RingLog", "Whitelist",
    "BlocklistEmitter", "PfEnforcer", "AsnMap", "Policy", "Event",
    "Collector", "parse_line", "parse_event", "ban_key",
    "DEFAULT_TIERS", "DEFAULT_PARSERS",
]

# --------------------------------------------------------------------------
# Ban policy
# --------------------------------------------------------------------------

# Progressive ban durations in seconds. The Nth ban of the same key lands in
# tier N (clamped to the last tier). Offence history is remembered for
# ``forget_after`` seconds after the last offence, so waiting out a ban does
# not reset the ladder.
DEFAULT_TIERS: Tuple[int, ...] = (
    15 * 60,            # 1st ban: 15 minutes
    60 * 60,            # 2nd:      1 hour
    6 * 60 * 60,        # 3rd:      6 hours
    24 * 60 * 60,       # 4th:     24 hours
    72 * 60 * 60,       # 5th:     72 hours
    7 * 24 * 60 * 60,   # 6th+:     7 days
)

MAX_LINE_BYTES = 16 * 1024      # longer log lines are truncated before parsing


@dataclass
class BanTier:
    """A resolved, currently active ban."""

    ip: str                 # an address or a CIDR prefix (the ban key)
    offenses: int
    expires_at: float
    reason: str


@dataclass
class BanRecord:
    offenses: int = 0
    weight: float = 0.0
    first_seen: float = 0.0
    last_seen: float = 0.0
    expires_at: float = 0.0
    reason: str = ""


class BanTable:
    """Per-key progressive ban state with time-based decay and memory.

    All time is passed in explicitly (``now``) so the logic is deterministic
    and unit-testable.

    * ``max_horizon`` -- no ban ever reaches past ``now + max_horizon``.
    * ``forget_after`` -- a row is kept (inactive) for this long after its last
      offence so the next ban escalates. 0 restores v1 behaviour (forget at
      expiry).
    * ``max_rows`` -- hard cap on rows; when full, the least valuable inactive
      memory rows are evicted first, then the soonest-expiring active rows.
    """

    def __init__(self, tiers: Sequence[int] = DEFAULT_TIERS,
                 max_horizon: int = 30 * 24 * 60 * 60,
                 forget_after: int = 30 * 24 * 60 * 60,
                 max_rows: int = 200_000) -> None:
        if not tiers:
            raise ValueError("tiers must be non-empty")
        if any(int(t) <= 0 for t in tiers):
            raise ValueError("tiers must be positive")
        if max_horizon <= 0:
            raise ValueError("max_horizon must be positive")
        if forget_after < 0:
            raise ValueError("forget_after must be >= 0")
        if max_rows <= 0:
            raise ValueError("max_rows must be positive")
        self.tiers: Tuple[int, ...] = tuple(int(t) for t in tiers)
        self.max_horizon = int(max_horizon)
        self.forget_after = int(forget_after)
        self.max_rows = int(max_rows)
        self._rows: Dict[str, BanRecord] = {}
        self.evicted = 0

    # -- core ---------------------------------------------------------------
    def observe(self, ip: str, now: float, weight: float = 1.0,
                reason: str = "", max_duration: Optional[int] = None,
                count: bool = True, fixed: Optional[int] = None) -> BanRecord:
        """Record one ban-worthy offence for ``ip`` and (re)compute its ban.

        ``count=False`` bans without raising the offence count (used for
        spray-lockdown bans, which must stay first-tier for a typo).
        """
        rec = self._rows.get(ip)
        if rec is None:
            if len(self._rows) >= self.max_rows:
                self._evict(now)
            rec = BanRecord(first_seen=now)
            self._rows[ip] = rec
        if count:
            rec.offenses += 1
        rec.weight += float(weight)
        rec.last_seen = now
        if reason:
            rec.reason = reason
        tier_index = max(0, min(rec.offenses - 1, len(self.tiers) - 1))
        duration = self.tiers[tier_index] if fixed is None else int(fixed)
        if max_duration is not None:
            duration = min(duration, int(max_duration))
        # Extend from the later of now / current expiry (never shortens)...
        base = max(now, rec.expires_at)
        # ...but never past now + max_horizon.
        rec.expires_at = min(base + duration, now + self.max_horizon)
        return rec

    def is_active(self, ip: str, now: float) -> bool:
        rec = self._rows.get(ip)
        return rec is not None and rec.expires_at > now

    def decay(self, now: float) -> int:
        """Forget rows whose ban has expired AND whose memory has lapsed.

        Returns the number of rows removed.
        """
        dead = [ip for ip, r in self._rows.items()
                if r.expires_at <= now and r.last_seen + self.forget_after <= now]
        for ip in dead:
            del self._rows[ip]
        return len(dead)

    def active(self, now: float) -> List[BanTier]:
        """Currently banned keys, newest-expiry first."""
        out = [BanTier(ip=ip, offenses=r.offenses, expires_at=r.expires_at,
                       reason=r.reason)
               for ip, r in self._rows.items() if r.expires_at > now]
        out.sort(key=lambda b: b.expires_at, reverse=True)
        return out

    def active_count(self, now: float) -> int:
        return sum(1 for r in self._rows.values() if r.expires_at > now)

    def snapshot(self) -> Dict[str, BanRecord]:
        return dict(self._rows)

    def _evict(self, now: float) -> None:
        # Evict ~1% (at least one) of rows: inactive memory first (oldest
        # last_seen), then active rows with the soonest expiry.
        n = max(1, self.max_rows // 100)
        inactive = sorted((r.last_seen, ip) for ip, r in self._rows.items()
                          if r.expires_at <= now)
        victims = [ip for _, ip in inactive[:n]]
        if len(victims) < n:
            act = sorted((r.expires_at, ip) for ip, r in self._rows.items()
                         if r.expires_at > now)
            victims += [ip for _, ip in act[: n - len(victims)]]
        for ip in victims:
            self._rows.pop(ip, None)
        self.evicted += len(victims)

    # -- persistence --------------------------------------------------------
    def to_dict(self) -> Dict[str, Dict]:
        return {
            ip: {"offenses": r.offenses, "weight": r.weight,
                 "first_seen": r.first_seen, "last_seen": r.last_seen,
                 "expires_at": r.expires_at, "reason": r.reason}
            for ip, r in self._rows.items()
        }

    def load_dict(self, data: Dict[str, Dict], now: float = 0.0,
                  key_filter: Optional[Callable[[str], bool]] = None) -> None:
        """Replace state from a saved snapshot.

        Rows that are neither active nor still remembered are dropped, invalid
        rows are skipped, and ``key_filter`` (if given) must accept the key --
        the collector uses it so a tampered state file can never smuggle a
        whitelisted or private address into the blocklist.
        """
        self._rows = {}
        if not isinstance(data, dict):
            return
        for ip, d in data.items():
            if not isinstance(ip, str) or not isinstance(d, dict):
                continue
            if key_filter is not None and not key_filter(ip):
                continue
            try:                     # one bad row must never sink the others
                exp = float(d.get("expires_at", 0.0))
                last = float(d.get("last_seen", 0.0))
                offenses = int(d.get("offenses", 1))
                weight = float(d.get("weight", 1.0) or 0.0)
                first = float(d.get("first_seen", 0.0) or 0.0)
                if any(v != v or v in (float("inf"), float("-inf")) for v in (exp, last, weight, first)):
                    continue                          # NaN / infinity guard
                exp = min(exp, now + self.max_horizon)  # never trust a saved expiry
                if exp <= now and last + self.forget_after <= now:
                    continue
                if len(self._rows) >= self.max_rows:
                    break
                self._rows[ip] = BanRecord(
                    offenses=max(1, min(offenses, 10_000)), weight=weight,
                    first_seen=first, last_seen=last, expires_at=exp,
                    reason=_safe(str(d.get("reason", "")), 64))
            except (TypeError, ValueError, OverflowError, AttributeError):
                continue

    def __len__(self) -> int:
        return len(self._rows)


# --------------------------------------------------------------------------
# Address handling (fail-closed)
# --------------------------------------------------------------------------

@functools.lru_cache(maxsize=16384)
def _addr(s: str):
    """Parse an address; unwrap IPv4-mapped IPv6. None if invalid."""
    if not isinstance(s, str) or not s or len(s) > 64:
        return None
    try:
        a = ipaddress.ip_address(s.strip().strip("[]"))
    except ValueError:
        return None
    if a.version == 6:
        if a.ipv4_mapped is not None:
            a = a.ipv4_mapped
        elif int(a) >> 32 == _NAT64_PREFIX:       # 64:ff9b::/96 embeds IPv4
            a = ipaddress.IPv4Address(int(a) & 0xFFFFFFFF)
    return a


_NAT64_PREFIX = int(ipaddress.IPv6Address("64:ff9b::")) >> 32


def _v4_int(s: str) -> Optional[int]:
    """Fast strict dotted-quad parse (same acceptance rules as ipaddress)."""
    parts = s.split(".")
    if len(parts) != 4:
        return None
    x = 0
    for p in parts:
        if not p or len(p) > 3 or not p.isdigit() or not p.isascii():
            return None
        if len(p) > 1 and p[0] == "0":
            return None                  # ipaddress rejects leading zeros
        o = int(p)
        if o > 255:
            return None
        x = (x << 8) | o
    return x


def _v4_str(x: int) -> str:
    return "%d.%d.%d.%d" % (x >> 24, (x >> 16) & 255, (x >> 8) & 255, x & 255)


_V4_GLOBAL: Dict[int, bool] = {}
_SPECIAL_192_0_0 = 0xC00000            # 192.0.0.0/24 >> 8: has sub-/24 exceptions


def _v4_is_global(x: int) -> bool:
    """is_global (and not multicast) for an IPv4 int, cached per /24.

    Every IANA special-purpose IPv4 block is /24 or wider except inside
    192.0.0.0/24, which is always evaluated exactly.
    """
    blk = x >> 8
    if blk == _SPECIAL_192_0_0:
        a = ipaddress.IPv4Address(x)
        return bool(a.is_global) and not a.is_multicast
    r = _V4_GLOBAL.get(blk)
    if r is None:
        a = ipaddress.IPv4Address(x)
        r = bool(a.is_global) and not a.is_multicast
        if len(_V4_GLOBAL) > 1 << 16:
            _V4_GLOBAL.clear()
        _V4_GLOBAL[blk] = r
    return r


def _valid_ip(s: str) -> bool:
    if not isinstance(s, str):
        return False
    if _v4_int(s) is not None:
        return True
    return _addr(s) is not None


def _is_bannable_addr(a) -> bool:
    """Only globally routable unicast addresses may ever be banned."""
    if a.version == 4:
        return _v4_is_global(int(a))
    return bool(a.is_global) and not a.is_multicast


@functools.lru_cache(maxsize=16384)
def ban_key(ip: str) -> Optional[str]:
    """The key an address is scored and banned under.

    IPv4 -> the address itself. IPv6 -> its /64, because a single host
    normally controls a whole /64 and can rotate through it at will.
    """
    a = _addr(ip)
    if a is None:
        return None
    if a.version == 4:
        return str(a)
    return str(ipaddress.ip_network((a, 64), strict=False))


@functools.lru_cache(maxsize=16384)
def _key_net(key: str):
    try:
        return ipaddress.ip_network(key, strict=False)
    except ValueError:
        return None


class Whitelist:
    """CIDR whitelist. Anything here is NEVER banned.

    Defaults always include RFC1918 / loopback / link-local / ULA. On top of
    this the collector refuses every non-global address (CGNAT, documentation,
    reserved, multicast...), and IPv4-mapped IPv6 is unwrapped before checks.
    """

    _ALWAYS = (
        "127.0.0.0/8", "::1/128",
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
        "169.254.0.0/16", "fe80::/10", "fc00::/7",
        "100.64.0.0/10",
    )

    def __init__(self, extra_cidrs: Iterable[str] = ()) -> None:
        self._nets = []
        self.rejected: List[str] = []
        for c in list(self._ALWAYS) + list(extra_cidrs or ()):
            try:
                self._nets.append(ipaddress.ip_network(str(c).strip(), strict=False))
            except ValueError:
                self.rejected.append(str(c))   # bad entry must not crash
        iv = sorted((int(n.network_address), int(n.broadcast_address))
                    for n in self._nets if n.version == 4)
        merged: List[List[int]] = []
        for a, b in iv:
            if merged and a <= merged[-1][1] + 1:
                merged[-1][1] = max(merged[-1][1], b)
            else:
                merged.append([a, b])
        self._v4_starts = [m[0] for m in merged]
        self._v4_ends = [m[1] for m in merged]

    def contains_v4(self, x: int) -> bool:
        i = bisect.bisect_right(self._v4_starts, x) - 1
        return i >= 0 and x <= self._v4_ends[i]

    def contains(self, ip: str) -> bool:
        x = _v4_int(ip) if isinstance(ip, str) else None
        if x is not None:
            return self.contains_v4(x)
        a = _addr(ip)
        if a is None:
            return False
        return any(a.version == n.version and a in n for n in self._nets)

    def overlaps(self, net) -> bool:
        """True if any address of ``net`` (a network or CIDR) is whitelisted."""
        if isinstance(net, str):
            net = _key_net(net)
            if net is None:
                return True        # unparseable -> treat as protected
        return any(net.version == n.version and net.overlaps(n) for n in self._nets)


def _key_is_bannable(key: str, wl: Whitelist) -> bool:
    net = _key_net(key)
    if net is None:
        return False
    if wl.overlaps(net):
        return False
    first, last = net.network_address, net.broadcast_address
    return _is_bannable_addr(first) and _is_bannable_addr(last)


# --------------------------------------------------------------------------
# Self-trimming ring log (no logrotate, no flush cron)
# --------------------------------------------------------------------------

_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)


class RingLog:
    """A byte-capped append log that trims itself from the front.

    Hard guarantee: once ``append`` returns, the file is <= ``max_bytes``.
    """

    def __init__(self, path: str, max_bytes: int = 5 * 1024 * 1024,
                 trim_to: float = 0.8) -> None:
        if max_bytes <= 0:
            raise ValueError("max_bytes must be positive")
        if not 0.0 < trim_to < 1.0:
            raise ValueError("trim_to must be between 0 and 1")
        self.path = path
        self.hard_cap = int(max_bytes)
        self.target = max(1, int(max_bytes * trim_to))

    def append(self, line: str) -> None:
        data = (_safe(line.rstrip("\n"), 4096) + "\n").encode("utf-8", "replace")
        if len(data) > self.hard_cap:
            data = data[: self.hard_cap - 1] + b"\n"
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | _NOFOLLOW, 0o640)
        with os.fdopen(fd, "ab") as fh:
            fh.write(data)
        if os.path.getsize(self.path) > self.hard_cap:
            self._trim()

    def _trim(self) -> None:
        with open(self.path, "rb") as fh:
            fh.seek(-self.target, os.SEEK_END)
            tail = fh.read()
        nl = tail.find(b"\n")
        if 0 <= nl < len(tail) - 1:
            tail = tail[nl + 1:]
        tmp = self.path + ".tmp"
        try:
            os.unlink(tmp)
        except OSError:
            pass
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW, 0o640)
        with os.fdopen(fd, "wb") as fh:
            fh.write(tail)
        os.replace(tmp, self.path)

    def size(self) -> int:
        try:
            return os.path.getsize(self.path)
        except OSError:
            return 0

    def read_text(self) -> str:
        try:
            with open(self.path, "r", encoding="utf-8", errors="replace") as fh:
                return fh.read()
        except OSError:
            return ""


_SAFE_RE = re.compile(r"[^\x20-\x7e]")


def _safe(s: str, limit: int = 64) -> str:
    """Strip control/non-printable characters (log-forging guard) and cap."""
    return _SAFE_RE.sub("?", s)[:limit]


# --------------------------------------------------------------------------
# Blocklist emitter (atomic) and pf enforcer
# --------------------------------------------------------------------------

class BlocklistEmitter:
    """Writes the active blocklist, one address or CIDR per line, atomically."""

    def __init__(self, path: str) -> None:
        self.path = path
        self.last_digest = ""
        self.changed = False

    def write(self, ips: Iterable[str], header: Optional[str] = None) -> int:
        uniq = sorted(set(ips))
        digest = hashlib.sha256("\n".join(uniq).encode()).hexdigest()
        self.changed = digest != self.last_digest
        d = os.path.dirname(self.path) or "."
        fd, tmp = tempfile.mkstemp(dir=d, prefix=".bl-", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                if header:
                    for hline in header.splitlines():
                        fh.write("# " + _safe(hline, 200) + "\n")
                for ip in uniq:
                    fh.write(ip + "\n")
            os.chmod(tmp, 0o644)
            os.replace(tmp, self.path)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)
        self.last_digest = digest
        return len(uniq)


_TABLE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,30}$")


class PfEnforcer:
    """Pushes the blocklist into a pf table and kills states of new bans.

    Runs the local ``pfctl`` binary with a fixed argument list (no shell).
    Every address argument is re-validated as an IP/CIDR immediately before
    use, so log content can never reach the command line.

    Why it matters against ARTEX: a URL-table alias refreshes on a schedule
    (often hourly), and pf keeps passing packets that belong to an existing
    state. Without a table push + state kill, an agent that already has a
    session keeps it.
    """

    def __init__(self, table: str = "GrowlerGrid_Block", pfctl: str = "/sbin/pfctl",
                 kill_states: bool = True,
                 runner: Optional[Callable[..., object]] = None,
                 timeout: int = 15) -> None:
        if not _TABLE_RE.match(table or ""):
            raise ValueError("invalid pf table name: %r" % (table,))
        if not os.path.isabs(pfctl):
            raise ValueError("pfctl path must be absolute")
        self.table = table
        self.pfctl = pfctl
        self.kill_states = bool(kill_states)
        self.runner = runner or subprocess.run
        self.timeout = int(timeout)
        self.errors = 0
        self.calls = 0

    def _run(self, args: List[str]) -> bool:
        self.calls += 1
        try:
            res = self.runner([self.pfctl] + args, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              timeout=self.timeout, check=False, shell=False)
            rc = getattr(res, "returncode", 0)
            if rc != 0:
                self.errors += 1
                return False
            return True
        except (OSError, subprocess.SubprocessError):
            self.errors += 1
            return False

    def sync(self, path: str) -> bool:
        """Atomically replace the pf table contents with the blocklist file."""
        return self._run(["-q", "-t", self.table, "-T", "replace", "-f", path])

    def kill(self, keys: Iterable[str]) -> int:
        """Kill pf states from and to each newly banned key. Returns count."""
        if not self.kill_states:
            return 0
        n = 0
        for k in keys:
            net = _key_net(k)
            if net is None:
                continue                      # never pass unvalidated text
            k = str(net) if net.prefixlen != net.max_prefixlen else str(net.network_address)
            anyaddr = "0.0.0.0/0" if net.version == 4 else "::/0"
            self._run(["-q", "-k", k])                 # states FROM the attacker
            self._run(["-q", "-k", anyaddr, "-k", k])  # states TO the attacker
            n += 1
        return n


# --------------------------------------------------------------------------
# Optional offline ASN map (ip2asn TSV) -- never downloads anything
# --------------------------------------------------------------------------

class AsnMap:
    """Offline IP -> ASN lookup from an ip2asn-style TSV file.

    Format (tab-separated): range_start, range_end, as_number, country, name.
    Works with ip2asn-v4.tsv, ip2asn-v6.tsv or ip2asn-combined.tsv. You
    download the file yourself; the collector never fetches anything.
    """

    def __init__(self) -> None:
        self._starts = {4: [], 6: []}
        self._ends = {4: [], 6: []}
        self._asn = {4: [], 6: []}
        self.names: Dict[int, str] = {}
        self.rows = 0

    @classmethod
    def load(cls, path: str, max_rows: int = 2_000_000) -> "AsnMap":
        m = cls()
        rows = {4: [], 6: []}
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for i, line in enumerate(fh):
                if i >= max_rows:
                    break
                parts = line.rstrip("\n").split("\t")
                if len(parts) < 3:
                    continue
                try:
                    a = ipaddress.ip_address(parts[0])
                    b = ipaddress.ip_address(parts[1])
                    asn = int(parts[2])
                except ValueError:
                    continue
                if asn <= 0 or a.version != b.version:
                    continue
                rows[a.version].append((int(a), int(b), asn))
                if len(parts) >= 5 and asn not in m.names:
                    m.names[asn] = _safe(parts[4], 40)
        for v in (4, 6):
            rows[v].sort()
            m._starts[v] = [r[0] for r in rows[v]]
            m._ends[v] = [r[1] for r in rows[v]]
            m._asn[v] = [r[2] for r in rows[v]]
            m.rows += len(rows[v])
        return m

    def lookup(self, ip: str) -> int:
        a = _addr(ip.split("/")[0]) if isinstance(ip, str) else None
        if a is None:
            return 0
        v, x = a.version, int(a)
        i = bisect.bisect_right(self._starts[v], x) - 1
        if i >= 0 and x <= self._ends[v][i]:
            return self._asn[v][i]
        return 0


# --------------------------------------------------------------------------
# Events and parsers
# --------------------------------------------------------------------------

@dataclass
class Event:
    ip: str
    weight: float
    reason: str
    strong: bool = True          # False = spoofable evidence (no TCP handshake)
    dst: str = ""
    dport: int = 0
    user: str = ""
    status: int = 0
    tool_ua: bool = False
    kind: str = ""               # "auth" | "http" | ""
    framable: bool = False       # a browser (or unknown client) made this request: a
                                 # hostile page could have caused it, so it can only
                                 # ever earn a short, non-escalating ban
    ts: Optional[float] = None   # event time from the log itself, if timezone-aware


_IP_TOKEN = r"[0-9A-Fa-f:.]{3,45}"

TOOL_UA_RE = re.compile(
    r"(python-requests|python-urllib|aiohttp|go-http-client|curl/|wget/|libwww-perl|"
    r"okhttp|nuclei|sqlmap|nikto|zgrab|masscan|nmap|httpx|gobuster|ffuf|dirbuster|"
    r"feroxbuster|wpscan|hydra|medusa|whatweb|wfuzz|katana|subfinder|naabu|xray)",
    re.IGNORECASE)


_RFC5424_HDR = re.compile(r"<\d{1,3}>1 (?P<ts>\S{1,64}) \S{1,255} \S{1,48} \S{1,128} \S{1,32} ")
_BSD_HDR = re.compile(r"(?:<\d{1,3}>)?[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d \S{1,255} "
                      r"[^:\s\[]{1,48}(?:\[\d{1,10}\])?: ")
_OFFSET_FIX = re.compile(r"([+-]\d\d)(\d\d)$")


def _parse_iso(ts: str) -> Optional[float]:
    """Epoch seconds for an ISO-8601 timestamp WITH a timezone, else None."""
    t = ts.strip()
    if t.endswith("Z"):
        t = t[:-1] + "+00:00"
    t = _OFFSET_FIX.sub(r"\1:\2", t)
    m = re.match(r"(.*T\d\d:\d\d:\d\d)(\.\d+)?([+-]\d\d:\d\d)$", t)
    if not m:
        return None
    frac = (m.group(2) or "")[:7]
    try:
        return datetime.datetime.fromisoformat(m.group(1) + frac + m.group(3)).timestamp()
    except ValueError:
        return None


def _split_syslog(line: str) -> Tuple[str, Optional[float]]:
    """Strip an RFC 5424 or BSD syslog header. Returns (message, epoch or None).

    Only the syslog daemon writes the header, so anything parsed relative to
    the start of the returned message is anchored to text no attacker controls.
    """
    m = _RFC5424_HDR.match(line)
    if m:
        rest = line[m.end():]
        ts = _parse_iso(m.group("ts"))
        if rest.startswith("- "):
            return rest[2:], ts
        if rest.startswith("["):              # structured data: skip balanced [...]
            i, n, quote = 0, len(rest), False
            while i < n:
                c = rest[i]
                if quote:
                    if c == "\\":
                        i += 1
                    elif c == '"':
                        quote = False
                elif c == '"':
                    quote = True
                elif c == "]" and (i + 1 >= n or rest[i + 1] != "["):
                    return rest[i + 2:], ts
                i += 1
            return "", ts
        return rest, ts
    m = _BSD_HDR.match(line)
    if m:
        return line[m.end():], None            # BSD time has no year or zone
    return line, None


def _decoy_parser(line: str) -> Optional[Event]:
    # Decoy/tarpit log: "<epoch> <ip> ..." or "<ip> ...". A decoy hit needs a
    # completed TCP handshake, so it is strong (unspoofable) evidence.
    parts = line.split()
    for cand in parts[1:2] + parts[0:1]:
        if _valid_ip(cand):
            ts = None
            if cand is not parts[0] and parts[0].isdigit() and len(parts[0]) <= 12:
                ts = float(parts[0])
            return Event(cand, 3.0, "decoy", strong=True, ts=ts)
    return None


def _suricata_eve_parser(line: str) -> Optional[Event]:
    # Suricata EVE JSON alert events only. TCP alerts are strong evidence;
    # UDP/ICMP alerts can be triggered with a spoofed source, so they are weak
    # and capped at 1.0.
    line = line.strip()
    if not line or line[0] != "{":
        return None
    try:
        ev = json.loads(line)
    except (ValueError, TypeError, RecursionError):
        return None
    if not isinstance(ev, dict) or ev.get("event_type") != "alert":
        return None
    ip = ev.get("src_ip")
    if not isinstance(ip, str) or not _valid_ip(ip):
        return None
    alert = ev.get("alert") if isinstance(ev.get("alert"), dict) else {}
    try:
        sev = int(alert.get("severity") or 3)
    except (TypeError, ValueError):
        sev = 3
    weight = 3.0 if sev <= 1 else (2.0 if sev == 2 else 1.0)
    flow = ev.get("flow") if isinstance(ev.get("flow"), dict) else {}
    # The alerting packet must come from the side that opened the flow. An
    # alert on reply traffic (e.g. a server we contacted) never bans that server.
    fsrc = flow.get("src_ip")
    if isinstance(fsrc, str) and _valid_ip(fsrc) and _addr(fsrc) != _addr(ip):
        return None
    if ev.get("direction") == "to_client":
        return None
    try:
        to_server = int(flow.get("pkts_toserver") or 0)
        to_client = int(flow.get("pkts_toclient") or 0)
    except (TypeError, ValueError):
        to_server = to_client = 0
    proto = str(ev.get("proto", "")).upper()
    # Strong only for a TCP flow with traffic both ways past the handshake
    # (>= 3 packets in, >= 1 out): a forged SYN cannot produce that.
    app = ev.get("app_proto")
    # Suricata hands stream data to the app layer (and sets app_proto) only on a
    # reassembled, established TCP session: a forged SYN never gets that far.
    # app_proto "failed" means Suricata could not identify the protocol.
    strong = (proto == "TCP" and isinstance(app, str) and app not in ("", "failed") and
              to_server >= 3 and to_client >= 2)
    if not strong:
        weight = min(weight, 1.0)
    dst = ev.get("dest_ip") if isinstance(ev.get("dest_ip"), str) else ""
    try:
        dport = int(ev.get("dest_port") or 0)
    except (TypeError, ValueError):
        dport = 0
    ts = _parse_iso(ev["timestamp"]) if isinstance(ev.get("timestamp"), str) else None
    return Event(ip, weight, "suricata", strong=strong, dst=dst, dport=dport, ts=ts)


def _filterlog_fields(line: str) -> Optional[List[str]]:
    """Extract the CSV body of an OPNsense/pfSense filterlog line."""
    i = line.find("filterlog")
    body = line[i:] if i >= 0 else line
    # RFC5424: "... filterlog PID - [sd] CSV"  or BSD: "filterlog[PID]: CSV"
    j = body.rfind("] ")
    if j >= 0 and body.count(",") > 8:
        body = body[j + 2:]
    elif ": " in body:
        body = body.split(": ", 1)[1]
    f = body.strip().split(",")
    return f if len(f) >= 12 else None


def _firewall_parser(line: str) -> Optional[Event]:
    """OPNsense filterlog: only inbound BLOCK lines; take the CSV source field.

    A blocked packet needs no handshake and can carry a forged source, so this
    is weak evidence (0.5). It bans on its own only through fan-out (one
    source probing many destinations/ports), and such bans are short.
    """
    f = _filterlog_fields(line)
    if f is not None:
        for i in range(len(f) - 3):
            if f[i] in ("block", "reject") and f[i + 1] == "in" and f[i + 2] in ("4", "6"):
                v = f[i + 2]
                if v == "4":
                    si, di = i + 12, i + 13
                    proto = f[i + 10].lower() if len(f) > i + 10 else ""
                else:
                    si, di = i + 9, i + 10
                    proto = f[i + 6].lower() if len(f) > i + 6 else ""
                if len(f) <= di:
                    return None
                src, dst = f[si], f[di]
                if not _valid_ip(src):
                    return None
                dport = 0
                if proto in ("tcp", "udp") and len(f) > di + 2:
                    try:
                        dport = int(f[di + 2])
                    except ValueError:
                        dport = 0
                return Event(src, 0.5, "firewall", strong=False,
                             dst=dst if _valid_ip(dst) else "", dport=dport)
        return None
    # Legacy pf-style text: "block in on igb0 proto tcp from SRC to DST port N".
    # Linear token scan (no backtracking regex): hostile lines cannot stall it.
    toks = line.split()
    try:
        b = toks.index("block")
        i = toks.index("in", b + 1)
        f = toks.index("from", i + 1)
    except ValueError:
        return None
    if f + 1 >= len(toks) or not _valid_ip(toks[f + 1]):
        return None
    src, dst, dport = toks[f + 1], "", 0
    k = f + 2
    if k + 1 < len(toks) and toks[k] == "port":
        k += 2
    if k + 1 < len(toks) and toks[k] == "to" and _valid_ip(toks[k + 1]):
        dst = toks[k + 1]
        if k + 3 < len(toks) and toks[k + 2] == "port" and toks[k + 3].isdigit():
            dport = int(toks[k + 3][:5])
    return Event(src, 0.5, "firewall", strong=False, dst=dst, dport=dport)


# sshd: anchored at END of line so an attacker-controlled username containing
# "from <ip> port <n>" cannot frame another address. Each regex is tried once,
# from the LAST keyword occurrence, so hostile lines cost linear time.
_SSH_KEYS = ("Failed password for ", "Failed publickey for ", "Failed none for ",
             "Failed keyboard-interactive/pam for ", "Invalid user ",
             "Disconnected from authenticating user ",
             "Connection closed by authenticating user ")
_SSH_FAIL_RE = re.compile(
    r"(?:Failed (?:password|publickey|keyboard-interactive/pam|none) for "
    r"(?:invalid user )?(?P<u1>.*?)|Invalid user (?P<u2>.*?)|"
    r"Disconnected from authenticating user (?P<u3>.*?)|"
    r"Connection closed by authenticating user (?P<u4>.*?))"
    r" from (?P<ip>" + _IP_TOKEN + r") port \d+(?: ssh2)?(?: \[preauth\])?\s*$")
# OPNsense web GUI / generic "authentication error ... from <ip>" at line end.
_GUI_FAIL_RE = re.compile(
    r"[Aa]uthentication (?:error|failure) for (?:user )?'?(?P<user>[^'\s]{0,64})'?"
    r"[^\n]{0,256}? from:? ?(?P<ip>" + _IP_TOKEN + r")\s*$")
# PAM: "authentication failure; ... rhost=<ip> ... user=<u>" (user is AFTER rhost)
_PAM_FAIL_RE = re.compile(
    r"authentication failure;[^\n]{0,512}?\brhost=(?P<ip>" + _IP_TOKEN + r")(?:\s|$)"
    r"(?:[^\n]{0,256}?\buser=(?P<user>\S{0,64}))?")


def _auth_parser(line: str) -> Optional[Event]:
    """Failed logins (sshd, OPNsense GUI, PAM). Strong: needs a real session."""
    msg, ts = _split_syslog(line)
    idx = max(msg.rfind(k) for k in _SSH_KEYS)
    if idx >= 0:
        m = _SSH_FAIL_RE.match(msg, idx)
        if m and _valid_ip(m.group("ip")):
            user = m.group("u1") or m.group("u2") or m.group("u3") or m.group("u4") or ""
            return Event(m.group("ip"), 1.0, "authfail", strong=True,
                         user=_safe(user, 64), kind="auth", ts=ts)
    idx = max(msg.rfind("uthentication error for "), msg.rfind("uthentication failure for "))
    if idx >= 1:
        m = _GUI_FAIL_RE.match(msg, idx - 1)
        if m and _valid_ip(m.group("ip")):
            return Event(m.group("ip"), 1.0, "authfail", strong=True,
                         user=_safe(m.group("user") or "", 64), kind="auth", ts=ts)
    idx = msg.find("authentication failure;")
    if idx >= 0:
        m = _PAM_FAIL_RE.match(msg, idx)
        if m and _valid_ip(m.group("ip")):
            return Event(m.group("ip"), 1.0, "authfail", strong=True,
                         user=_safe(m.group("user") or "", 64), kind="auth", ts=ts)
    return None


# Common/combined access log (nginx, Apache, Caddy text), optionally behind a
# syslog prefix. The address field is the TCP peer as logged by the proxy --
# configure your proxy to log the socket peer, never X-Forwarded-For.
_HTTP_RE = re.compile(
    r'(?P<ip>' + _IP_TOKEN + r') \S{1,64} (?P<user>[^\n]{0,256}?) '
    r'\[(?P<date>\d\d/[A-Za-z]{3}/\d{4}:\d\d:\d\d:\d\d [+-]\d{4})\] "(?P<req>[^"]{0,8192})" '
    r'(?P<status>\d{3}) \S{1,32}(?: "(?P<ref>[^"]{0,4096})" "(?P<ua>[^"]{0,2048})")?')
# HAProxy httplog (the OPNsense os-haproxy default), optionally syslog-wrapped:
#   <ip>:<port> [date] frontend backend/server Tq/Tw/Tc/Tr/Ta status bytes ...
#   [{captured|headers}] "METHOD /path HTTP/1.1"
_HAPROXY_RE = re.compile(
    r'(?P<ipport>[0-9A-Fa-f:.\[\]]{3,54}:\d{1,5}) \[[^\]]{1,64}\] \S{1,128} '
    r'\S{1,256} -?\d{1,9}/-?\d{1,9}/-?\d{1,9}/-?\d{1,9}/\+?-?\d{1,9} (?P<status>-?\d{1,3}) '
    r'[^"{]{0,512}(?:\{(?P<hdrs>[^}]{0,2048})\} )?"')


_HTTP_FALLBACK_IP = re.compile(r"(?P<ip>" + _IP_TOKEN + r") \S{1,64} ")
_HTTP_FALLBACK_STATUS = re.compile(r'" ([1-5]\d\d) ')


_TAIL_STATUS = re.compile(r'" ([1-5]\d\d) (?:\d{1,20}|-)$')


def _unescaped_quote_before(s: str, end: int) -> int:
    """Index of the last '"' before ``end`` that is not backslash-escaped, or -1."""
    i = s.rfind('"', 0, end)
    while i >= 0:
        k = 0
        j = i - 1
        while j >= 0 and s[j] == "\\":
            k += 1
            j -= 1
        if k % 2 == 0:
            return i
        i = s.rfind('"', 0, j + 1)
    return -1


def _tail_status(msg: str) -> Optional[Tuple[int, Optional[str]]]:
    """Read status (and User-Agent) from the END of a common/combined log line.

    The server writes these last fields itself; attacker-controlled referer and
    UA strings are escaped, so their quotes can be skipped exactly. Unlike a
    left-to-right search this cannot be steered or exhausted by padding."""
    t = msg.rstrip()
    ua = None
    if t.endswith('"'):
        q_ua = _unescaped_quote_before(t, len(t) - 1)          # opening quote of UA
        if q_ua < 2 or t[q_ua - 1] != " " or t[q_ua - 2] != '"':
            return None
        q_ref = _unescaped_quote_before(t, q_ua - 2)            # opening quote of referer
        if q_ref < 1 or t[q_ref - 1] != " ":
            return None
        ua = t[q_ua + 1:len(t) - 1][:2048]
        t = t[:q_ref - 1]
    m = _TAIL_STATUS.search(t, max(0, len(t) - 40))
    if not m:
        return None
    q = m.start()
    if _unescaped_quote_before(t, q + 1) != q:                 # that quote must be real
        return None
    return int(m.group(1)), ua


def _fallback_status(msg: str) -> Optional[int]:
    """First '" NNN ' whose quote is NOT escaped (Apache writes a literal quote
    inside a field as \\" and a backslash as \\\\, so a real closing quote is
    preceded by an even number of backslashes)."""
    for n, m in enumerate(_HTTP_FALLBACK_STATUS.finditer(msg)):
        if n >= 4096:
            break
        i = m.start() - 1
        k = 0
        while i >= 0 and msg[i] == "\\" and k < 4096:
            k += 1
            i -= 1
        if k % 2 == 0:
            return int(m.group(1))
    return None
_HTTP_FALLBACK_DATE = re.compile(r"\[(\d\d/[A-Za-z]{3}/\d{4}:\d\d:\d\d:\d\d [+-]\d{4})\]")


def ev_dict_ts(doc: Dict) -> Optional[float]:
    """Caddy JSON logs carry "ts" as epoch seconds."""
    t = doc.get("ts")
    return float(t) if isinstance(t, (int, float)) and not isinstance(t, bool) else None


def _http_time(date: str) -> Optional[float]:
    try:
        return datetime.datetime.strptime(date, "%d/%b/%Y:%H:%M:%S %z").timestamp()
    except ValueError:
        return None


# Honey paths: secrets, VCS metadata, backups and debug endpoints that no real
# visitor asks for (the same idea as CrowdSec's http-sensitive-files and
# fail2ban's botsearch). Matched per path segment: no regex, linear time.
_HONEY_SEGS = frozenset((".env", ".git", ".svn", ".hg", ".bzr", ".aws", ".ssh", ".docker",
                         ".kube", ".ds_store", ".htpasswd", ".npmrc", ".pypirc",
                         ".git-credentials", "id_rsa", "id_ecdsa", "id_ed25519",
                         "eval-stdin.php", "heapdump"))
_HONEY_FILES = frozenset(("backup.zip", "backup.tar", "backup.tar.gz", "backup.tgz",
                          "backup.sql", "dump.sql", "database.sql", "db.sql",
                          "wp-config.php.bak", "wp-config.php.old", "wp-config.php~",
                          "config.php.bak", "web.config.bak"))
HONEY_TOOL_WEIGHT = 1.5      # from a scripted client (tool or empty User-Agent)
HONEY_OTHER_WEIGHT = 0.25    # from a browser UA: a hostile page could make a
                             # visitor's browser request these, so no more than a 404
BROWSER_DENIED_WEIGHT = 0.5  # 401/403/407 from a browser or unknown client (an
                             # <img> tag on a hostile page can trigger these)


def honey_path(path: str) -> bool:
    """True when a request path asks for a well-known secret or debug file."""
    if not path or path[0] != "/":
        return False
    p = path[:1024].split("?", 1)[0].split("#", 1)[0].lower()
    segs = p.split("/")
    if len(segs) > 64:
        return False
    for i, seg in enumerate(segs):
        if seg in _HONEY_SEGS or seg.startswith(".env."):
            return True
        if seg == "actuator" and i + 1 < len(segs) and segs[i + 1] in ("env", "heapdump"):
            return True
    last = segs[-1]
    return last in _HONEY_FILES or last.endswith((".sql.gz", ".swp"))


def _http_event(ip: str, status: int, ua: str, path: str = "") -> Optional[Event]:
    if not _valid_ip(ip):
        return None
    if status in (401, 403, 407):
        w = 1.0
    elif status == 429:
        w = 1.0
    elif status in (400, 404, 405):
        w = 0.25
    else:
        w = 0.0
    tool = bool(ua is not None and (ua.strip() in ("", "-") or TOOL_UA_RE.search(ua[:2048])))
    if not tool and status in (401, 403, 407):
        w = BROWSER_DENIED_WEIGHT
    if path and honey_path(path):
        w = max(w, HONEY_TOOL_WEIGHT if tool else HONEY_OTHER_WEIGHT)
    return Event(ip, w, "http", strong=True, status=status, tool_ua=tool, kind="http",
                 framable=not tool)


def _req_path(req: Optional[str]) -> str:
    """Path from a request line 'METHOD /path HTTP/x' (empty if malformed)."""
    if not req:
        return ""
    parts = req[:2048].split(" ", 2)
    return parts[1] if len(parts) >= 2 else ""


def _http_parser(line: str) -> Optional[Event]:
    """Web/API access logs (nginx, HAProxy httplog, Apache, Caddy JSON)."""
    s = line.strip()
    if s.startswith("{"):
        try:
            jdoc = json.loads(s)
        except (ValueError, TypeError, RecursionError):
            return None
        if not isinstance(jdoc, dict):
            return None
        req = jdoc.get("request") if isinstance(jdoc.get("request"), dict) else {}
        ip = req.get("remote_ip") or jdoc.get("remote_ip") or jdoc.get("client_ip") or ""
        try:
            status = int(jdoc.get("status") or 0)
        except (TypeError, ValueError):
            return None
        hdrs = req.get("headers") if isinstance(req.get("headers"), dict) else {}
        ua = hdrs.get("User-Agent") or ""
        if isinstance(ua, list):
            ua = ua[0] if ua and isinstance(ua[0], str) else ""
        uri = req.get("uri") if isinstance(req.get("uri"), str) else ""
        ev = _http_event(str(ip), status, str(ua), uri) if status else None
        if ev is not None:
            raw_ts = ev_dict_ts(jdoc)
            ev.ts = raw_ts
        return ev
    msg, sts = _split_syslog(s)
    m = _HAPROXY_RE.match(msg)
    if m:
        ipport = m.group("ipport")
        ip = ipport.rsplit(":", 1)[0].strip("[]")
        try:
            status = int(m.group("status"))
        except ValueError:
            return None
        if status <= 0:
            return None
        hdrs = m.group("hdrs")
        ua = None if hdrs is None else hdrs       # captured headers, if configured
        ev = _http_event(ip, status, ua if ua is not None else "x",
                         _req_path(msg[m.end():m.end() + 2048].split('"', 1)[0]))
        if ev is not None:
            ev.ts = sts
            if hdrs is None:
                ev.tool_ua = False                # no UA captured: no UA signal
        return ev
    # The client address must be the FIRST field of the message. A username
    # containing a fake "IP - user [date] ..." can no longer be matched.
    m = _HTTP_RE.match(msg)
    if not m:
        # Fallback so an attacker cannot blind this source by padding its own
        # line (huge username, escaped-byte path): the client is still the
        # FIRST field, and the status follows the request's closing quote
        # (proxies escape quotes inside fields, so the first '" NNN ' is real).
        f = _HTTP_FALLBACK_IP.match(msg)
        if not f:
            return None
        tail = _tail_status(msg)
        if tail is not None:
            st, fua = tail
        else:
            st, fua = _fallback_status(msg), None
        if not st:
            return None
        ev = _http_event(f.group("ip"), st, fua)
        if ev is not None and fua is None:
            ev.tool_ua = False
            d = _HTTP_FALLBACK_DATE.search(msg, 0, 512)
            ev.ts = _http_time(d.group(1)) if d else None
        return ev
    ev = _http_event(m.group("ip"), int(m.group("status")), m.group("ua") or "",
                     _req_path(m.group("req")))
    if ev is not None:
        ev.ts = _http_time(m.group("date"))
    return ev


DEFAULT_PARSERS: Dict[str, Callable[[str], Optional[Event]]] = {
    "decoy": _decoy_parser,
    "suricata": _suricata_eve_parser,
    "firewall": _firewall_parser,
    "auth": _auth_parser,
    "http": _http_parser,
}


def parse_event(line: str, source: str) -> Optional[Event]:
    """Parse one line from a named source into an Event (or None)."""
    parser = DEFAULT_PARSERS.get(source)
    if parser is None or not isinstance(line, str):
        return None
    if len(line) > MAX_LINE_BYTES:
        line = line[:MAX_LINE_BYTES]
    try:
        ev = parser(line)
    except Exception:            # a parser bug must never kill the daemon
        return None
    if ev is None:
        return None
    # Canonicalise the address at the boundary: every Event carries a clean,
    # valid IP string (no whitespace, brackets or alternate spellings).
    if _v4_int(ev.ip) is None:
        a = _addr(ev.ip)
        if a is None:
            return None
        ev.ip = str(a)
    return ev


def parse_line(line: str, source: str) -> Optional[Tuple[str, float, str]]:
    """v1-compatible wrapper: (ip, weight, reason) or None."""
    ev = parse_event(line, source)
    if ev is None:
        return None
    return (ev.ip, ev.weight, ev.reason)


# --------------------------------------------------------------------------
# Detection policy
# --------------------------------------------------------------------------

@dataclass
class Policy:
    ban_threshold: float = 3.0          # windowed score that triggers a ban
    score_window: int = 600             # seconds of evidence that count
    weak_max_ban: int = 3600            # cap for bans built on spoofable evidence only
    fanout_window: int = 60
    fanout_threshold: int = 12          # distinct (dst, port) targets in window
    fanout_bonus: float = 3.0
    http_rate_window: int = 60
    http_rate_threshold: int = 600      # requests per window from one key
    http_rate_bonus: float = 3.0
    tool_ua_weight: float = 0.5         # weak hint, counted once per window
    spray_users_threshold: int = 3      # distinct usernames from one key
    spray_users_bonus: float = 3.0
    dist_spray_window: int = 3600       # low-and-slow sprays pace themselves
    dist_spray_sources: int = 5         # distinct keys failing the same username
    spray_lockdown: bool = True         # during an active spray, a new source failing that
                                        # username is banned on its FIRST failure
    prefix_window: int = 3600
    prefix_v4_len: int = 24
    prefix_v6_len: int = 48
    prefix_min_hosts: int = 4           # strong-evidence bans inside one prefix
    prefix_max_ban: int = 24 * 3600
    asn_window: int = 3600
    asn_pressure_hosts: int = 8         # strong bans from one ASN -> fast path
    asn_fast_factor: float = 0.5        # threshold multiplier on the fast path
    asn_watch: Tuple[int, ...] = ()     # ASNs you always want on the fast path
    breaker_window: int = 60
    breaker_max_weak_bans: int = 200    # weak-evidence bans allowed per window
    breaker_override_fanouts: int = 3   # sustained scanning (N fan-out windows) bans even while the breaker is open...
    breaker_override_max: int = 20      # ...but at most this many such bans per breaker window
    lockdown_repeat_bans: int = 3       # the Nth spray-lockdown ban of one source...
    lockdown_repeat_window: int = 21600 # ...within this window escalates normally
    browser_repeat_bans: int = 8        # the Nth browser-only ban of one source...
    browser_repeat_window: int = 86400  # ...within this window escalates normally
    v6_browser_prefix_hosts: int = 16   # distinct /64s with browser-only bans in one /48
                                        # within prefix_window -> a capped (<= 1 h) /48 ban
    max_tracked: int = 100_000          # sources with real (strong) evidence being scored
    max_tracked_weak: int = 25_000      # sources seen only with spoofable evidence
    max_emit: int = 100_000             # entries written to the pf table

    @classmethod
    def from_dict(cls, d: Optional[Dict]) -> "Policy":
        p = cls()
        for k, v in (d or {}).items():
            if not hasattr(p, k):
                raise ValueError("unknown policy key: %s" % k)
            cur = getattr(p, k)
            if isinstance(cur, bool):
                if not isinstance(v, bool):
                    raise ValueError("%s must be true or false" % k)
            try:
                if isinstance(cur, tuple):
                    v = tuple(int(x) for x in v)
                elif isinstance(cur, float):
                    if isinstance(v, bool):
                        raise ValueError
                    v = float(v)
                    if v != v or v in (float("inf"), float("-inf")):
                        raise ValueError
                elif isinstance(cur, int) and not isinstance(cur, bool):
                    if isinstance(v, bool) or (isinstance(v, float) and v != int(v)):
                        raise ValueError
                    v = int(v)
            except (TypeError, ValueError, OverflowError):
                raise ValueError("%s has an invalid value" % k) from None
            setattr(p, k, v)
        p.validate()
        return p

    def validate(self) -> None:
        if self.ban_threshold <= 0:
            raise ValueError("ban_threshold must be > 0")
        for name in ("score_window", "fanout_window", "http_rate_window",
                     "dist_spray_window", "prefix_window", "asn_window",
                     "breaker_window", "weak_max_ban", "prefix_max_ban",
                     "max_tracked", "max_tracked_weak", "max_emit", "fanout_threshold",
                     "http_rate_threshold", "spray_users_threshold",
                     "dist_spray_sources", "prefix_min_hosts",
                     "asn_pressure_hosts", "breaker_max_weak_bans", "breaker_override_fanouts",
                     "breaker_override_max", "lockdown_repeat_bans", "lockdown_repeat_window",
                     "browser_repeat_bans", "browser_repeat_window", "v6_browser_prefix_hosts"):
            if getattr(self, name) <= 0:
                raise ValueError("%s must be > 0" % name)
        if not 8 <= self.prefix_v4_len <= 32:
            raise ValueError("prefix_v4_len must be 8..32 (never wider than /8)")
        if not 32 <= self.prefix_v6_len <= 64:
            raise ValueError("prefix_v6_len must be 32..64")
        if not 0 < self.asn_fast_factor <= 1:
            raise ValueError("asn_fast_factor must be in (0, 1]")
        if not self.ban_threshold <= 1000:
            raise ValueError("ban_threshold must be <= 1000")
        for name in ("fanout_bonus", "http_rate_bonus", "tool_ua_weight", "spray_users_bonus"):
            if not 0 <= getattr(self, name) <= 1000:
                raise ValueError("%s must be between 0 and 1000" % name)
        day30 = 30 * 86400
        for name in ("score_window", "fanout_window", "http_rate_window", "dist_spray_window",
                     "prefix_window", "asn_window", "breaker_window", "weak_max_ban",
                     "prefix_max_ban", "lockdown_repeat_window", "browser_repeat_window"):
            if getattr(self, name) > day30:
                raise ValueError("%s must be <= %d seconds (30 days)" % (name, day30))
        limits = {"max_tracked": 1_000_000, "max_tracked_weak": 1_000_000,
                  "max_emit": 1_000_000, "fanout_threshold": 65_536,
                  "http_rate_threshold": 100_000, "spray_users_threshold": 64,
                  "dist_spray_sources": 256, "prefix_min_hosts": 256,
                  "asn_pressure_hosts": 100_000, "breaker_max_weak_bans": 1_000_000,
                  "breaker_override_fanouts": 1000, "breaker_override_max": 1_000_000,
                  "lockdown_repeat_bans": 64, "browser_repeat_bans": 64,
                  "v6_browser_prefix_hosts": 4096}
        for name, hi in limits.items():
            if getattr(self, name) > hi:
                raise ValueError("%s must be <= %d" % (name, hi))
        if any(not 0 < a < 2 ** 32 for a in self.asn_watch):
            raise ValueError("asn_watch entries must be valid ASNs")


class _KeyState:
    """Per-source scoring state. Containers are allocated lazily: most sources
    in a flood send one spoofed packet and never need more than ``events``."""

    __slots__ = ("events", "users", "targets", "reqs", "ua_flag_at", "fan_at",
                 "rate_at", "spray_at", "fan_hist")

    def __init__(self) -> None:
        self.events: collections.deque = collections.deque(maxlen=256)  # (t, w, strong, framable, kind)
        self.users: Optional[Dict[str, float]] = None
        self.targets: Optional[Dict[Tuple[str, int], float]] = None
        self.reqs: Optional[collections.deque] = None
        self.ua_flag_at = -1e18
        self.fan_at = -1e18
        self.rate_at = -1e18
        self.spray_at = -1e18
        self.fan_hist: Optional[collections.deque] = None   # times fan-out fired


# --------------------------------------------------------------------------
# Collector -- ties it together (used by the daemon; pure w.r.t. inputs)
# --------------------------------------------------------------------------

@dataclass
class Collector:
    table: BanTable
    whitelist: Whitelist
    emitter: BlocklistEmitter
    ring: Optional[RingLog] = None
    policy: Policy = field(default_factory=Policy)
    asn: Optional[AsnMap] = None
    enforcer: Optional[PfEnforcer] = None
    processed: int = 0                 # events that changed state
    skipped_whitelist: int = 0
    skipped_invalid: int = 0
    suppressed: int = 0                # events from keys already banned
    stale: int = 0                     # events older than the scoring window (log replay)
    breaker_trips: int = 0
    bans: int = 0
    prefix_bans: int = 0
    alerts: int = 0
    parsed_by_source: Dict[str, int] = field(default_factory=dict)
    stale_by_source: Dict[str, int] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self._state: "collections.OrderedDict[str, _KeyState]" = collections.OrderedDict()
        self._weak: "collections.OrderedDict[str, _KeyState]" = collections.OrderedDict()
        self._prefix_hits: Dict[str, Dict[str, float]] = {}
        self._asn_hits: Dict[int, Dict[str, float]] = {}
        self._user_fails: Dict[str, Dict[str, float]] = {}
        self._spray_seen: Dict[str, float] = {}
        self._lock_hist: Dict[str, collections.deque] = {}
        self._v6_browser_hits: Dict[str, Dict[str, float]] = {}
        self._weak_bans: collections.deque = collections.deque()
        self._override_bans: collections.deque = collections.deque()
        self._last_breaker_alert = -1e18
        self._pending_kill: Set[str] = set()
        self._last_sync = -1e18
        self._last_sync_alert = -1e18
        self.resync_interval = 60.0
        self.dirty = False

    # -- helpers ------------------------------------------------------------
    def _log(self, now: float, msg: str) -> None:
        if self.ring is not None:
            self.ring.append("%d %s" % (int(now), msg))

    def _alert(self, now: float, msg: str) -> None:
        self.alerts += 1
        self._log(now, "ALERT " + msg)

    def _key_state(self, key: str, strong: bool) -> _KeyState:
        """Scoring state, in two separately bounded pools.

        Keys seen only with spoofable evidence live in the weak pool, so a
        spoofed flood can only evict other spoofable state -- never the
        partial score of a source that has shown real (strong) evidence.
        """
        st = self._state.get(key)
        if st is not None:
            self._state.move_to_end(key)
            return st
        st = self._weak.get(key)
        if st is not None:
            if strong:                           # promote on first strong event
                del self._weak[key]
                return self._put(self._state, key, st)
            self._weak.move_to_end(key)
            return st
        return self._put(self._state if strong else self._weak, key, _KeyState())

    def _put(self, pool, key, st):
        cap = self.policy.max_tracked if pool is self._state else self.policy.max_tracked_weak
        if len(pool) >= cap:
            pool.popitem(last=False)            # evict least-recently-seen
        pool[key] = st
        return st

    def _covering_active(self, key: str, now: float) -> Optional[str]:
        """Return the active ban (key itself or a covering prefix), if any."""
        if self.table.is_active(key, now):
            return key
        net = _key_net(key)
        if net is None:
            return None
        plen = self.policy.prefix_v4_len if net.version == 4 else self.policy.prefix_v6_len
        if plen < net.prefixlen:
            sup = str(net.supernet(new_prefix=plen))
            if self.table.is_active(sup, now):
                return sup
        return None

    def _breaker_open(self, now: float) -> bool:
        w = self.policy.breaker_window
        while self._weak_bans and self._weak_bans[0] <= now - w:
            self._weak_bans.popleft()
        return len(self._weak_bans) >= self.policy.breaker_max_weak_bans

    def _repeat(self, key: str, now: float, kind: str, n: int, window: int) -> bool:
        """Record a capped ban of ``kind``; True on the Nth within ``window``.

        One typo, or one visit to a hostile page, now and then stays a fixed
        15-minute ban; a source that keeps earning capped bans escalates like
        any other attacker."""
        hk = kind + "|" + key
        h = self._lock_hist.get(hk)
        if h is None:
            if len(self._lock_hist) >= 50_000:
                self._lock_hist.pop(next(iter(self._lock_hist)))
            h = self._lock_hist[hk] = collections.deque(maxlen=64)
        h.append(now)
        while h and h[0] <= now - window:
            h.popleft()
        return len(h) >= n

    def _override_ok(self, now: float) -> bool:
        w = self.policy.breaker_window
        while self._override_bans and self._override_bans[0] <= now - w:
            self._override_bans.popleft()
        return len(self._override_bans) < self.policy.breaker_override_max

    @staticmethod
    def _prune(d: Dict, cutoff: float) -> None:
        for k in [k for k, t in d.items() if t <= cutoff]:
            del d[k]

    # -- main entry ---------------------------------------------------------
    def ingest(self, line: str, source: str, now: float) -> bool:
        """Process one raw line. Returns True if it produced/updated a ban."""
        ev = parse_event(line, source)
        if ev is None:
            self.skipped_invalid += 1
            return False
        self.parsed_by_source[source] = self.parsed_by_source.get(source, 0) + 1
        if ev.ts is not None and ev.ts < now - self.policy.score_window:
            # A replayed backlog (first start, restart after downtime) must not
            # compress hours of history into one scoring window.
            self.stale += 1
            self.stale_by_source[source] = self.stale_by_source.get(source, 0) + 1
            return False
        x = _v4_int(ev.ip)
        if x is not None:                     # fast, exact IPv4 path
            if not _v4_is_global(x) or self.whitelist.contains_v4(x):
                self.skipped_whitelist += 1    # FAIL-CLOSED
                return False
            key = _v4_str(x)
            if self.table.is_active(key, now):
                self.suppressed += 1
                return False
            plen = self.policy.prefix_v4_len
            if plen < 32:
                m = (0xFFFFFFFF << (32 - plen)) & 0xFFFFFFFF
                if self.table.is_active("%s/%d" % (_v4_str(x & m), plen), now):
                    self.suppressed += 1
                    return False
            return self._score(key, ev, now)
        a = _addr(ev.ip)
        if a is None:
            self.skipped_invalid += 1
            return False
        if not _is_bannable_addr(a) or self.whitelist.contains(str(a)):
            self.skipped_whitelist += 1        # FAIL-CLOSED
            return False
        key = ban_key(str(a))
        if key is None or not _key_is_bannable(key, self.whitelist):
            self.skipped_whitelist += 1
            return False
        if self._covering_active(key, now) is not None:
            self.suppressed += 1               # the ban is already doing its job
            return False
        return self._score(key, ev, now)

    def _score(self, key: str, ev: Event, now: float) -> bool:
        p = self.policy
        st = self._key_state(key, ev.strong)
        reasons = [ev.reason]
        weight = ev.weight
        bonus = 0.0

        # Tool-like or empty user agent: weak hint, once per window.
        if ev.tool_ua and now - st.ua_flag_at >= p.score_window:
            bonus += p.tool_ua_weight
            st.ua_flag_at = now
            reasons.append("tool-ua")

        # Fan-out: one source probing many targets (scan / surface mapping).
        if ev.dst or ev.dport:
            if st.targets is None:
                st.targets = {}
            st.targets[(ev.dst, ev.dport)] = now
            if len(st.targets) > 4 * p.fanout_threshold:
                self._prune(st.targets, now - p.fanout_window)
                while len(st.targets) > 4 * p.fanout_threshold:
                    st.targets.pop(next(iter(st.targets)))
            recent = sum(1 for t in st.targets.values() if t > now - p.fanout_window)
            if recent >= p.fanout_threshold and now - st.fan_at >= p.fanout_window:
                bonus += p.fanout_bonus
                st.fan_at = now
                if st.fan_hist is None:
                    st.fan_hist = collections.deque(maxlen=16)
                st.fan_hist.append(now)
                reasons.append("fanout:%d" % recent)

        # HTTP request velocity.
        if ev.kind == "http":
            if st.reqs is None:
                st.reqs = collections.deque(maxlen=max(64, p.http_rate_threshold + 1))
            st.reqs.append(now)
            while st.reqs and st.reqs[0] <= now - p.http_rate_window:
                st.reqs.popleft()
            if len(st.reqs) >= p.http_rate_threshold and now - st.rate_at >= p.http_rate_window:
                bonus += p.http_rate_bonus
                st.rate_at = now
                reasons.append("rate:%d" % len(st.reqs))

        # Password spraying from one key (many usernames).
        dist_hit = False
        spray_bonus = 0.0
        if ev.kind == "auth" and ev.user:
            if st.users is None:
                st.users = {}
            st.users[ev.user] = now
            if len(st.users) > 64:
                self._prune(st.users, now - p.score_window)
                while len(st.users) > 64:
                    st.users.pop(next(iter(st.users)))
            recent_users = sum(1 for t in st.users.values() if t > now - p.score_window)
            if recent_users >= p.spray_users_threshold and now - st.spray_at >= p.score_window:
                bonus += p.spray_users_bonus
                st.spray_at = now
                reasons.append("spray-users:%d" % recent_users)
            dist_hit = self._distributed_spray(key, ev.user, now)
            if dist_hit:
                # The failure that reveals the spray bans its source like the
                # others. While the spray is active, spray_lockdown (default)
                # bans a NEW source on its first failure on that username: low-
                # and-slow sprays try each address once. With spray_lockdown off,
                # new sources get half the threshold (banned on a 2nd failure).
                full = dist_hit == "new" or p.spray_lockdown
                spray_bonus = p.ban_threshold if full else p.ban_threshold / 2.0
                bonus += spray_bonus
                reasons.append("dist-spray")

        if weight <= 0 and bonus <= 0:
            return False

        st.events.append((now, weight + bonus, ev.strong, ev.framable, ev.reason))
        while st.events and st.events[0][0] <= now - p.score_window:
            st.events.popleft()
        score = sum(e[1] for e in st.events)
        strong_score = sum(e[1] for e in st.events if e[2])
        # Evidence nobody else can cause: strong and not from a browser request.
        solid_score = sum(e[1] for e in st.events if e[2] and not e[3])

        threshold = p.ban_threshold
        asn = self.asn.lookup(key) if self.asn is not None else 0
        if asn and ev.kind != "auth" and (asn in p.asn_watch or self._asn_pressure(asn, now)):
            # Fast path: decoy, exploit, scan and scripted web-probing evidence
            # ONLY. Failed logins (real users make typos from hosting networks
            # too) and browser-made requests (a hostile page can cause them)
            # never count toward the lowered threshold.
            pool = [e for e in st.events if not e[3] and e[4] != "authfail"]
            fast_thr = threshold * p.asn_fast_factor
            if sum(e[1] for e in pool) >= fast_thr and score < threshold:
                threshold = fast_thr
                score = sum(e[1] for e in pool)
                strong_score = sum(e[1] for e in pool if e[2])
                solid_score = strong_score
        if score < threshold:
            return False
        # A strong (long, escalating, prefix-eligible) ban needs strong evidence
        # ON ITS OWN to reach the threshold; spoofable evidence can never be
        # topped up into a strong ban by one legitimate-looking event.
        strong = strong_score >= threshold
        if not strong and st.fan_at < now - p.score_window:
            # Spoofable evidence (blocked packets, alerts with no established
            # flow) can only ban through fan-out: one source probing many
            # targets. Forged alerts "from" a victim never ban it by themselves.
            return False
        # A ban that only the spray bonus made possible (the source's own
        # evidence is below the threshold) is a fixed first-tier ban: it does
        # not raise the offence count or feed prefix/ASN escalation, so a
        # typo during a live spray costs 15 minutes, never more.
        capped = ""
        if strong:
            if spray_bonus > 0 and solid_score - spray_bonus < threshold:
                capped = "spray"
            elif solid_score < threshold:
                # Browser-made requests were needed to get here: a hostile page
                # or email could have caused them, so the ban stays short. If
                # the source ALSO failed logins, repeats escalate quickly (see
                # _ban), so browser noise can't launder password guessing.
                capped = "browser"
                if any(e[2] and not e[3] and e[4] == "authfail" for e in st.events):
                    capped = "browser-auth"
        return self._ban(key, now, score, strong, "+".join(reasons), asn, st,
                         capped=capped, solid=strong and not capped and
                         solid_score - spray_bonus >= threshold)

    def _ban(self, key: str, now: float, score: float, strong: bool,
             reason: str, asn: int, st: Optional[_KeyState],
             capped: str = "", solid: bool = False) -> bool:
        p = self.policy
        no_prefix = False
        if capped == "browser-auth":
            if self._repeat(key, now, "browser-auth", p.lockdown_repeat_bans,
                            p.lockdown_repeat_window):
                capped = ""      # failed logins + browser noise, again and again:
                no_prefix = True # escalate this address, but never its subnet
            else:
                capped = "browser"
        vec = ""
        fails = 0
        if st is not None and st.events:
            vec = ",".join(sorted({e[4] for e in st.events if len(e) > 4}))
            # the source's OWN failed logins behind this ban
            fails = sum(1 for e in st.events if len(e) > 4 and e[4] == "authfail"
                        and e[2] and not e[3])
        uh = ""
        if fails and st is not None and st.users:
            # short hashes (never the names) of the usernames this source tried
            names = sorted(u for u, tu in st.users.items() if tu > now - p.score_window)[:4]
            uh = ",".join(hashlib.sha256(u.encode("utf-8", "replace")).hexdigest()[:8]
                          for u in names)
        if capped == "spray" and self._repeat(key, now, "spray", p.lockdown_repeat_bans,
                                              p.lockdown_repeat_window):
            capped = ""          # a source that keeps coming back is a sprayer
        elif capped == "browser" and self._repeat(key, now, "browser", p.browser_repeat_bans,
                                                  p.browser_repeat_window):
            # Back again and again: this address now escalates (a web-only
            # guesser posing as a browser), but a hostile page left open in a
            # visitor's tab could cause this too, so the ban stays at most
            # weak_max_ban and never feeds prefix or ASN bans.
            capped = "browser-repeat"
        if not strong:
            sustained = (st is not None and st.fan_hist is not None and
                         sum(1 for t in st.fan_hist if t > now - p.score_window)
                         >= p.breaker_override_fanouts)
            if self._breaker_open(now) and not (sustained and self._override_ok(now)):
                # During a spoofed flood, single bursts wait. A source that keeps
                # scanning across several windows is still banned, but only
                # within a budget (breaker_override_max per window), so forged
                # sustained scans cannot ban addresses en masse.
                self.breaker_trips += 1
                if now - self._last_breaker_alert >= p.breaker_window:
                    self._last_breaker_alert = now
                    self._alert(now, "breaker open: >%d weak-evidence bans in %ds; "
                                "holding further weak bans (possible spoofed flood)"
                                % (p.breaker_max_weak_bans, p.breaker_window))
                return False
            if self._breaker_open(now):
                self._override_bans.append(now)
            self._weak_bans.append(now)
        if capped:
            reason = ("spray-lockdown:" if capped == "spray" else "browser-only:") + reason
        fixed: Optional[int] = None
        if capped == "browser-repeat":
            # longer than a plain browser ban, never above weak_max_ban, and
            # kept OUT of the offence count so it can't lengthen a real ban later
            fixed = p.weak_max_ban
            max_d: Optional[int] = p.weak_max_ban
        elif capped:
            max_d = self.table.tiers[0]
        else:
            max_d = None if strong else p.weak_max_ban
        rec = self.table.observe(key, now=now, weight=score, reason=_safe(reason, 64),
                                 max_duration=max_d, count=not capped, fixed=fixed)
        if st is not None:
            if capped:
                # keep the source's own (solid) evidence: the next real event
                # adds to it instead of starting from zero
                kept = [e for e in st.events if e[2] and not e[3]
                        and not (len(e) > 4 and e[4] == "authfail" and capped == "spray")]
                st.events.clear()
                st.events.extend(kept)
            else:
                st.events.clear()
        self.bans += 1
        self.processed += 1
        self.dirty = True
        self._pending_kill.add(key)
        self._log(now, "BAN %s reason=%s score=%.1f off=%d exp=%d ev=%s%s%s%s%s" % (
            key, _safe(reason, 64), score, rec.offenses, int(rec.expires_at),
            ("capped-" + capped) if capped else
            ("solid" if solid else "strong" if strong else "weak"),
            (" asn=%d" % asn) if asn else "", (" vec=" + vec) if vec else "",
            (" fails=%d" % fails) if fails else "", (" uh=" + uh) if uh else ""))
        if capped in ("browser", "browser-repeat") and ":" in key:
            self._v6_browser_prefix(key, now)
        if strong and not capped and not no_prefix:
            self._prefix_escalate(key, now)
            if asn:
                self._asn_record(asn, key, now)
        return True

    # -- distributed behaviours --------------------------------------------
    def _distributed_spray(self, key: str, user: str, now: float):
        """Track one username failing from many sources.

        Returns "new" on the event that first crosses the threshold (the
        sources that failed BEFORE that moment are all banned), "ongoing" while
        a detected spray on this username is live (new sources then need a
        second failure), or "" when there is no spray.
        """
        p = self.policy
        d = self._user_fails.get(user)
        if d is None:
            if len(self._user_fails) >= 50_000:
                old = next(iter(self._user_fails))
                self._user_fails.pop(old)
                self._spray_seen.pop(old, None)
            d = self._user_fails[user] = {}
        d[key] = now
        if len(d) > 4 * p.dist_spray_sources or len(d) > 256:
            self._prune(d, now - p.dist_spray_window)
            while len(d) > 256:
                d.pop(next(iter(d)))
        live = [k for k, t in d.items() if t > now - p.dist_spray_window]
        seen = self._spray_seen.get(user)
        if seen is not None and seen > now - p.dist_spray_window:
            # Stay in lockdown only while the spray itself is still live (enough
            # distinct sources inside the window); one failure an hour does not
            # keep a username locked forever.
            if len(live) >= p.dist_spray_sources:
                self._spray_seen[user] = now
            return "ongoing"
        if len(live) < p.dist_spray_sources:
            return ""
        self._spray_seen[user] = now
        for k in live:
            if k == key or self._covering_active(k, now) is not None:
                continue
            self._ban(k, now, p.ban_threshold, True, "dist-spray:%s" % _safe(user, 24),
                      self.asn.lookup(k) if self.asn is not None else 0,
                      self._state.get(k) or self._weak.get(k), capped="spray")
        self._alert(now, "distributed spray on user %s from %d sources"
                    % (_safe(user, 32), len(live)))
        return "new"

    def _v6_browser_prefix(self, key: str, now: float) -> None:
        """IPv6 rotation with browser-only evidence: many /64s of one /48.

        A capped (<= weak_max_ban) /48 ban that never counts as an offence. IPv4
        /24s get no such ban: office NAT ranges hold many real browsers."""
        p = self.policy
        net = _key_net(key)
        if net is None or net.version != 6 or p.prefix_v6_len >= net.prefixlen:
            return
        sup = str(net.supernet(new_prefix=p.prefix_v6_len))
        hits = self._v6_browser_hits.get(sup)
        if hits is None:
            if len(self._v6_browser_hits) >= 50_000:
                self._v6_browser_hits.pop(next(iter(self._v6_browser_hits)))
            hits = self._v6_browser_hits[sup] = {}
        hits[key] = now
        self._prune(hits, now - p.prefix_window)
        while len(hits) > 4096:
            hits.pop(next(iter(hits)))
        if len(hits) < p.v6_browser_prefix_hosts or self.table.is_active(sup, now):
            return
        if not _key_is_bannable(sup, self.whitelist):
            return
        rec = self.table.observe(sup, now=now, weight=float(len(hits)),
                                 reason="prefix-browser:%d-nets" % len(hits),
                                 max_duration=p.weak_max_ban, count=False,
                                 fixed=p.weak_max_ban)
        self.prefix_bans += 1
        self.dirty = True
        self._pending_kill.add(sup)
        self._log(now, "BAN %s reason=prefix-browser:%d-nets score=%.1f off=%d exp=%d ev=capped-browser"
                  % (sup, len(hits), float(len(hits)), rec.offenses, int(rec.expires_at)))

    def _prefix_escalate(self, key: str, now: float) -> None:
        p = self.policy
        net = _key_net(key)
        if net is None:
            return
        plen = p.prefix_v4_len if net.version == 4 else p.prefix_v6_len
        if plen >= net.prefixlen:
            return
        sup = str(net.supernet(new_prefix=plen))
        hits = self._prefix_hits.setdefault(sup, {})
        hits[key] = now
        self._prune(hits, now - p.prefix_window)
        if len(self._prefix_hits) > 50_000:
            for k in list(self._prefix_hits)[:1000]:
                del self._prefix_hits[k]
        if len(hits) < p.prefix_min_hosts or self.table.is_active(sup, now):
            return
        if not _key_is_bannable(sup, self.whitelist):
            self._alert(now, "prefix %s has %d hostile hosts but overlaps protected space; "
                        "not escalating" % (sup, len(hits)))
            return
        rec = self.table.observe(sup, now=now, weight=float(len(hits)),
                                 reason="prefix:%d-hosts" % len(hits),
                                 max_duration=p.prefix_max_ban)
        self.prefix_bans += 1
        self.dirty = True
        self._pending_kill.add(sup)
        self._log(now, "BAN %s reason=prefix:%d-hosts off=%d exp=%d ev=strong"
                  % (sup, len(hits), rec.offenses, int(rec.expires_at)))

    def _asn_record(self, asn: int, key: str, now: float) -> None:
        d = self._asn_hits.setdefault(asn, {})
        d[key] = now
        if len(d) > 512:
            self._prune(d, now - self.policy.asn_window)
            while len(d) > 512:
                d.pop(next(iter(d)))

    def _asn_pressure(self, asn: int, now: float) -> bool:
        d = self._asn_hits.get(asn)
        if not d:
            return False
        cutoff = now - self.policy.asn_window
        return sum(1 for t in d.values() if t > cutoff) >= self.policy.asn_pressure_hosts

    # -- output -------------------------------------------------------------
    def emitted(self, now: float) -> List[str]:
        """Active keys to emit, prefixes absorbing their members, capped."""
        act = self.table.active(now)
        prefixes = [n for n in (_key_net(b.ip) for b in act)
                    if n is not None and n.prefixlen < (32 if n.version == 4 else 64)]
        out = []
        for b in act:
            n = _key_net(b.ip)
            if n is None or not _key_is_bannable(b.ip, self.whitelist):
                continue                       # defence in depth (INV-1)
            if any(pn != n and pn.version == n.version and n.subnet_of(pn) for pn in prefixes):
                continue
            out.append(b)
        if len(out) > self.policy.max_emit:
            out.sort(key=lambda b: (b.offenses, b.expires_at), reverse=True)
            out = out[: self.policy.max_emit]
        return [b.ip for b in out]

    def flush(self, now: float) -> int:
        """Decay, (re)write the blocklist, push to pf and kill new states."""
        self.table.decay(now)
        keys = self.emitted(now)
        n = self.emitter.write(
            keys, header="GrowlerGrid %s blocklist - generated %d - %d entries"
            % (__version__, int(now), len(keys)))
        if self.enforcer is not None:
            # Push on change, and re-push periodically: a replace is idempotent,
            # so a failed or externally flushed table heals itself.
            if self.emitter.changed or now - self._last_sync >= self.resync_interval:
                if self.enforcer.sync(self.emitter.path):
                    self._last_sync = now
                else:
                    self.emitter.last_digest = ""          # force a retry next flush
                    if now - self._last_sync_alert >= 300:
                        self._last_sync_alert = now
                        self._alert(now, "pfctl table sync failed (table %s); retrying"
                                    % self.enforcer.table)
            if self._pending_kill:
                live = [k for k in self._pending_kill if self.table.is_active(k, now)]
                self.enforcer.kill(sorted(live))
        self._pending_kill.clear()
        self.dirty = False
        return n

    def unban(self, target: str, now: float) -> List[str]:
        """Remove a ban (and its offence memory). ``target`` is an IP or CIDR.

        For an IP, its ban key and any covering prefix ban are removed.
        Returns the keys removed. Never raises on bad input.
        """
        removed: List[str] = []
        net = _key_net(str(target).strip()) if isinstance(target, str) else None
        if net is None:
            return removed
        if net.prefixlen == net.max_prefixlen:
            k = ban_key(str(net.network_address))
            cands = [k] if k else []
            if k:
                kn = _key_net(k)
                plen = self.policy.prefix_v4_len if kn.version == 4 else self.policy.prefix_v6_len
                if plen < kn.prefixlen:
                    cands.append(str(kn.supernet(new_prefix=plen)))
        else:
            cands = [str(net)] + [k for k in self.table._rows
                                  if (kn := _key_net(k)) is not None and kn.version == net.version
                                  and kn != net and kn.subnet_of(net)]
        rows = self.table._rows
        for c in cands:
            if rows.pop(c, None) is not None:
                removed.append(c)
            self._state.pop(c, None)
            self._weak.pop(c, None)
            self._lock_hist.pop("spray|" + c, None)
            self._lock_hist.pop("browser|" + c, None)
            self._lock_hist.pop("browser-auth|" + c, None)
        for d in list(self._prefix_hits.values()) + list(self._user_fails.values()) + \
                list(self._asn_hits.values()):
            for c in cands:
                d.pop(c, None)
        if removed:
            self.dirty = True
            self._log(now, "UNBAN %s" % " ".join(removed))
        return removed

    def force_sync(self, now: float) -> int:
        """Write and push unconditionally (used at start-up)."""
        self.emitter.last_digest = ""
        return self.flush(now)

    def tracked(self) -> int:
        return len(self._state) + len(self._weak)



# ---------------------------------------------------------------------------
# Attacker report: document and share what GrowlerGrid caught
# ---------------------------------------------------------------------------
# Built only from GrowlerGrid's own decision log (BAN/UNBAN lines). Shareable
# exports (AbuseIPDB, CrowdSec, plain list) include ONLY addresses that:
#   - kept failing logins (SSH, web GUI, PAM) after being banned: within 24
#     hours, 5+ bans each with the source's OWN failed logins behind it, or 4+
#     such bans with 6+ failures in total (no spoofable or browser-made bans
#     count), on 2+ different usernames (logged only as short hashes). A link scanner, crawler or
#     webhook tester can be steered into touching the decoy, fetching an
#     exploit-shaped URL or a honey path, but not into failing logins; a
#     locked-out user gives up or calls IT long before a 4th ban; typos
#     spread over weeks never qualify, AND
#   - were not unbanned afterwards and are not on the whitelist now.
# Decoy touches, IDS alerts and web evidence still appear in the LOCAL report
# and in the ARTEX-style label, but on their own they never make an address
# shareable.
# Everything else is reported locally but never shared, so GrowlerGrid can't
# be turned into a tool to smear an innocent address.

_BAN_LINE_RE = re.compile(
    r"^(?P<t>\d{1,11}) BAN (?P<key>\S{3,64}) reason=(?P<reason>\S{0,80}) score=(?P<score>[\d.]{1,12}) "
    r"off=(?P<off>\d{1,6}) exp=(?P<exp>\d{1,11}) ev=(?P<ev>[a-z-]{4,24})"
    r"(?: asn=(?P<asn>\d{1,10}))?(?: vec=(?P<vec>[a-z,-]{1,80}))?(?: fails=(?P<fails>\d{1,4}))?(?: uh=(?P<uh>[0-9a-f,]{8,35}))?$")
_UNBAN_LINE_RE = re.compile(r"^(?P<t>\d{1,11}) UNBAN (?P<keys>[0-9A-Fa-f:./ ]{3,4000})$")

_VECTOR_OF = (("decoy", "decoy"), ("suricata", "exploit"), ("authfail", "credential"),
              ("dist-spray", "spray"), ("spray-users", "spray"), ("fanout", "recon"),
              ("firewall", "recon"), ("http", "web"), ("rate", "web"), ("prefix", "rotation"))

# AbuseIPDB category IDs: 14 Port Scan, 15 Hacking, 18 Brute-Force,
# 21 Web App Attack, 22 SSH.
_ABUSE_CATS = {"recon": (14,), "exploit": (15,), "credential": (18,), "spray": (18,),
               "web": (21,), "decoy": (14,)}


def _vectors(reason: str, vec: str) -> Set[str]:
    out = set()
    text = reason + "," + vec
    for needle, name in _VECTOR_OF:
        if needle in text:
            out.add(name)
    return out


def build_report(lines: Iterable[str], now: float, since: float = 0.0,
                 prefixes: Optional[Iterable[str]] = None,
                 exclude: Optional[Callable[[str], bool]] = None) -> Dict:
    """Summarise BAN lines into per-attacker records and campaigns."""
    atk: Dict[str, Dict] = {}
    prefix_bans: Dict[str, Dict] = {}
    alerts = 0
    earliest = 0
    unbans: List[Tuple[int, str]] = []
    for raw in lines:
        line = raw.rstrip("\n")
        if not earliest and line[:1].isdigit():
            head = line.split(" ", 1)[0]
            earliest = int(head) if head.isdigit() and len(head) <= 11 else 0
        if " ALERT " in line[:16]:
            alerts += 1
            continue
        m = _BAN_LINE_RE.match(line)
        if not m:
            u = _UNBAN_LINE_RE.match(line)
            if u:
                for k in u.group("keys").split()[:256]:
                    unbans.append((int(u.group("t")), k))
            continue
        t = int(m.group("t"))
        if t < since:
            continue
        key, reason, ev = m.group("key"), m.group("reason"), m.group("ev")
        if reason.startswith("prefix"):
            pb = prefix_bans.setdefault(key, {"prefix": key, "first": t, "last": t, "bans": 0})
            pb["last"] = t
            pb["bans"] += 1
            continue
        a = atk.get(key)
        if a is None:
            if len(atk) >= 200_000:
                continue
            a = atk[key] = {"address": key, "first": t, "last": t, "bans": 0, "max_offence": 0,
                            "vectors": set(), "high_confidence": False, "asn": 0,
                            "users": set(), "unbanned": False, "solid_bans": 0,
                            "cred_bans": []}
        a["last"] = max(a["last"], t)
        a["first"] = min(a["first"], t)
        a["bans"] += 1
        a["max_offence"] = max(a["max_offence"], int(m.group("off")))
        a["vectors"] |= _vectors(reason, m.group("vec") or "")
        if m.group("asn"):
            a["asn"] = int(m.group("asn"))
        if ev == "solid":
            a["high_confidence"] = True
            a["solid_bans"] += 1
        if ev in ("solid", "strong", "capped-spray") and m.group("fails") \
                and len(a["cred_bans"]) < 2000:
            a["cred_bans"].append((t, int(m.group("fails")),
                                   tuple((m.group("uh") or "").split(",")[:4])))
        i = reason.find("dist-spray:")
        if i >= 0:
            a["users"].add(reason[i + 11:i + 35])
    nets = []
    for pfx in list(prefix_bans) + list(prefixes or ()):
        try:
            nets.append(ipaddress.ip_network(pfx, strict=False))
        except ValueError:
            pass
    for t_u, k in unbans:
        try:
            un = ipaddress.ip_network(k, strict=False)
        except ValueError:
            continue
        for a in atk.values():
            if a["last"] > t_u:
                continue
            try:
                an = ipaddress.ip_network(a["address"], strict=False)
            except ValueError:
                continue
            if an.version == un.version and (an.subnet_of(un) or un.subnet_of(an)):
                a["unbanned"] = True
    for a in atk.values():
        if exclude is not None and exclude(a["address"]):
            a["unbanned"] = True             # whitelisted now: treat as cleared
        why = []
        if len(a["vectors"] - {"rotation"}) >= 2:
            why.append("multi-vector")
        if a["max_offence"] >= 3:
            why.append("returns-after-ban")
        if "spray" in a["vectors"]:
            why.append("distributed-spray")
        try:
            ip = ipaddress.ip_network(a["address"], strict=False)
            if any(ip.version == n.version and ip.subnet_of(n) for n in nets):
                why.append("rotating-in-subnet")
                a["vectors"].add("rotation")
        except ValueError:
            pass
        # AI-agent campaigns (ARTEX and similar) chain these behaviours; one
        # alone is ordinary noise. This is a behaviour label, not attribution.
        a["artex_style"] = a["high_confidence"] and len(why) >= 2
        a["artex_why"] = why
        cb = sorted(a["cred_bans"])
        burst = False
        j = 0
        tot = 0
        for i in range(len(cb)):                     # sliding 24 h window
            tot += cb[i][1]
            while cb[i][0] - cb[j][0] > 86400:
                tot -= cb[j][1]
                j += 1
            n = i - j + 1
            if n >= 5 or (n >= 4 and tot >= 6):
                # ...and 2+ different usernames: a service steered into
                # "testing" a login to your box (SFTP/SSH connectors) repeats
                # one; real brute-forcers try many.
                names = {h for k in range(j, i + 1) for h in cb[k][2] if h}
                if len(names) >= 2:
                    burst = True
                    break
        a["shareable"] = bool(burst and not a["unbanned"] and "/" not in a["address"])
    recs = sorted(atk.values(), key=lambda a: (a["artex_style"], a["high_confidence"],
                                               a["max_offence"], a["bans"]), reverse=True)
    return {"generated": int(now), "since": int(since), "log_starts": earliest, "attackers": recs,
            "prefix_bans": sorted(prefix_bans.values(), key=lambda p: -p["bans"]),
            "alerts": alerts,
            "totals": {"addresses": len(recs),
                       "high_confidence": sum(1 for a in recs if a["high_confidence"]),
                       "shareable": sum(1 for a in recs if a["shareable"]),
                       "artex_style": sum(1 for a in recs if a["artex_style"]),
                       "prefix_bans": len(prefix_bans),
                       "bans": sum(a["bans"] for a in recs)}}


def _iso(t: int) -> str:
    return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def format_report(rep: Dict, fmt: str = "text", limit: int = 50) -> str:
    """Render a report: text | json | csv | abuseipdb | crowdsec | list."""
    recs = rep["attackers"]
    share = [a for a in recs if a["shareable"]]
    if fmt == "json":
        def enc(o):
            return sorted(o) if isinstance(o, set) else str(o)
        return json.dumps(rep, default=enc, indent=1)
    buf = io.StringIO()
    if fmt == "csv":
        w = csv.writer(buf, lineterminator="\n")
        w.writerow(["address", "first_seen_utc", "last_seen_utc", "bans", "max_offence",
                    "vectors", "high_confidence", "artex_style", "artex_why", "shareable",
                    "unbanned", "asn"])
        for a in recs:
            w.writerow([a["address"], _iso(a["first"]), _iso(a["last"]), a["bans"],
                        a["max_offence"], " ".join(sorted(a["vectors"])),
                        int(a["high_confidence"]), int(a["artex_style"]),
                        " ".join(a["artex_why"]), int(a["shareable"]), int(a["unbanned"]),
                        a["asn"] or ""])
        return buf.getvalue()
    if fmt == "abuseipdb":
        w = csv.writer(buf, lineterminator="\n")
        w.writerow(["IP", "Categories", "ReportDate", "Comment"])
        for a in share:
            cats = sorted({c for v in a["vectors"] for c in _ABUSE_CATS.get(v, ())}) or [15]
            comment = "GrowlerGrid %s: %s%s" % (
                __version__, ", ".join(sorted(a["vectors"])),
                "; AI-agent-style multi-stage attack (%s)" % ", ".join(a["artex_why"])
                if a["artex_style"] else "")
            w.writerow([a["address"], ",".join(str(c) for c in cats), _iso(a["last"]),
                        comment[:1000]])
        return buf.getvalue()
    if fmt == "crowdsec":
        w = csv.writer(buf, lineterminator="\n")
        w.writerow(["duration", "reason", "scope", "type", "value"])
        for a in share:
            scope = "range" if "/" in a["address"] else "ip"
            w.writerow(["24h", "growlergrid/%s" % ("artex-style" if a["artex_style"] else "attack"),
                        scope, "ban", a["address"]])
        return buf.getvalue()
    if fmt == "list":
        return "".join(a["address"] + "\n" for a in share)
    # text
    t = rep["totals"]
    out = ["GrowlerGrid %s attacker report" % __version__,
           "Generated %s, covering %s to now" % (
               _iso(rep["generated"]),
               _iso(max(rep["since"], rep.get("log_starts", 0)))
               if (rep["since"] or rep.get("log_starts")) else "the start of the log"),
           "(The decision log is a fixed-size ring: schedule a daily --report to keep history.)",
           "",
           "Addresses banned ............. %d (%d bans)" % (t["addresses"], t["bans"]),
           "High-confidence attackers .... %d" % t["high_confidence"],
           "Shareable (strict rules) ..... %d" % t["shareable"],
           "AI-agent (ARTEX-style) ....... %d  (2+ of: multi-vector, returns after ban,"
           " distributed spray, rotating in a subnet)" % t["artex_style"],
           "Subnets banned (rotation) .... %d" % t["prefix_bans"],
           "Alerts in log ................ %d" % rep["alerts"],
           ""]
    if recs:
        out.append("%-40s %-5s %-4s %-4s %-30s %s" % ("address", "conf", "bans", "off",
                                                        "vectors", "ARTEX-style because"))
        for a in recs[:limit]:
            out.append("%-40s %-5s %-4d %-4d %-30s %s" % (
                a["address"] + (" (unbanned)" if a["unbanned"] else ""),
                "share" if a["shareable"] else "high" if a["high_confidence"] else "low", a["bans"],
                a["max_offence"], ",".join(sorted(a["vectors"]))[:30],
                ", ".join(a["artex_why"]) if a["artex_style"] else ""))
        if len(recs) > limit:
            out.append("... %d more (use --format csv for all)" % (len(recs) - limit))
    for pb in rep["prefix_bans"][:20]:
        out.append("subnet %-24s banned %d time(s), %s to %s" % (
            pb["prefix"], pb["bans"], _iso(pb["first"]), _iso(pb["last"])))
    out += ["",
            "conf: share = included in --format abuseipdb | crowdsec | list;"
            " high = solid evidence but not shareable under the strict rules;"
            " low = spoofable, browser-made or spray-lockdown evidence. Only 'share'"
            " rows ever leave this box."]
    return "\n".join(out) + "\n"
