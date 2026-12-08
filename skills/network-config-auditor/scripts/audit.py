#!/usr/bin/env python3
"""network-config-auditor: deterministic security audit for network configs.

Supported inputs
  * Cisco IOS / IOS-XE (``show running-config`` output or a CLI script)
  * Linux iptables (``iptables-save`` output)

Usage
  python audit.py CONFIG [CONFIG ...] [--format md|json|text]
                  [--fail-on critical|high|medium|low] [--no-redact]
  python audit.py CONFIG --redact-only        # print a shareable, sanitized copy

Exit codes
  0  audit finished (and nothing at/above --fail-on was found)
  1  findings at/above --fail-on were found (use this to gate CI)
  2  input could not be read or its format was not recognised

No third-party packages. Python 3.10+.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import shlex
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ios_parser as iosp  # noqa: E402

SEVERITIES = ["critical", "high", "medium", "low", "info"]
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
SEV_PENALTY = {"critical": 25, "high": 10, "medium": 4, "low": 1, "info": 0}
# Checks that fire because something is *absent*; skipped for partial snippets.
ABSENCE_CHECKS = {"IOS-002", "IOS-006", "IOS-016", "IOS-017", "IOS-050", "IOS-051",
                  "IOS-052", "IOS-053", "IOS-054"}
SEV_ICON = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵", "info": "⚪"}


@dataclass
class Finding:
    id: str
    severity: str
    title: str
    detail: str
    evidence: list[str] = field(default_factory=list)  # "L12: text"
    fix: list[str] = field(default_factory=list)
    category: str = "general"


@dataclass
class Report:
    source: str
    platform: str
    device: str
    findings: list[Finding]

    @property
    def score(self) -> int:
        return max(0, 100 - sum(SEV_PENALTY[f.severity] for f in self.findings))

    @property
    def grade(self) -> str:
        s = self.score
        return "A" if s >= 90 else "B" if s >= 80 else "C" if s >= 65 else "D" if s >= 50 else "F"

    def counts(self) -> dict[str, int]:
        c = {s: 0 for s in SEVERITIES}
        for f in self.findings:
            c[f.severity] += 1
        return c


# --------------------------------------------------------------------------- #
# Redaction
# --------------------------------------------------------------------------- #

_REDACT_PATTERNS = [
    # enable secret 9 $9$..., username x secret 5 $1$..., password 7 0822455D0A16
    (re.compile(r"\b(secret|password)(\s+\d+)?\s+\S+", re.I), r"\1\2 <redacted>"),
    (re.compile(r"\b(snmp-server community)\s+\S+", re.I), r"\1 <redacted>"),
    (re.compile(r"\b(key-string|key)\s+(\d+\s+)?\S+$", re.I), r"\1 \2<redacted>"),
    (re.compile(r"\b(pre-shared-key|authentication-key|message-digest-key \d+ md5)\s+(\d+\s+)?\S+", re.I),
     r"\1 \2<redacted>"),
    (re.compile(r"\b(tacacs-server key|radius-server key)\s+(\d+\s+)?\S+", re.I), r"\1 \2<redacted>"),
]


def redact(text: str) -> str:
    out = []
    for line in text.splitlines():
        for pat, repl in _REDACT_PATTERNS:
            line = pat.sub(repl, line)
        out.append(line)
    return "\n".join(out)


# --------------------------------------------------------------------------- #
# Shared ACL / rule coverage helpers
# --------------------------------------------------------------------------- #

PORT_NAMES = {
    "ftp-data": 20, "ftp": 21, "ssh": 22, "telnet": 23, "smtp": 25, "domain": 53,
    "bootps": 67, "bootpc": 68, "tftp": 69, "www": 80, "http": 80, "pop3": 110,
    "sunrpc": 111, "ntp": 123, "netbios-ns": 137, "netbios-dgm": 138,
    "netbios-ss": 139, "imap": 143, "snmp": 161, "snmptrap": 162, "bgp": 179,
    "ldap": 389, "https": 443, "isakmp": 500, "syslog": 514, "rip": 520,
    "cmd": 514, "login": 513, "exec": 512, "lpd": 515, "kerberos": 88,
}


def _port(tok: str) -> int | None:
    if tok.isdigit():
        return int(tok)
    return PORT_NAMES.get(tok.lower())


@dataclass
class Match:
    """A normalised packet match. ``None`` in a field means 'any'."""
    proto: str | None
    src: ipaddress.IPv4Network | None
    dst: ipaddress.IPv4Network | None
    sport: tuple[int, int] | None
    dport: tuple[int, int] | None
    iface: str | None = None
    # Extra qualifiers we do not model (state, icmp type, flags...). They only make
    # the real match narrower, so a complex entry can be shadowed but never shadows.
    complex: bool = False
    # Negation ("! -s x") inverts a field, so we cannot reason about coverage at all.
    negated: bool = False


def _net_covers(a, b) -> bool:
    if a is None:
        return True
    if b is None:
        return False
    return b.subnet_of(a)


def _range_covers(a, b) -> bool:
    if a is None:
        return True
    if b is None:
        return False
    return a[0] <= b[0] and b[1] <= a[1]


def _proto_covers(a, b) -> bool:
    if a in (None, "ip", "all"):
        return True
    return a == b


def covers(a: Match, b: Match) -> bool:
    """True if every packet matched by ``b`` is also matched by ``a``."""
    if a.complex or a.negated or b.negated:
        return False
    return (
        _proto_covers(a.proto, b.proto)
        and _net_covers(a.src, b.src)
        and _net_covers(a.dst, b.dst)
        and _range_covers(a.sport, b.sport)
        and _range_covers(a.dport, b.dport)
        and (a.iface is None or a.iface == b.iface)
    )


# --------------------------------------------------------------------------- #
# Cisco IOS
# --------------------------------------------------------------------------- #

def _wildcard_to_net(addr: str, wildcard: str):
    try:
        w = int(ipaddress.IPv4Address(wildcard))
        if (w + 1) & w:  # wildcard bits must be contiguous (0.0.0.255 ok, 0.255.0.255 not)
            return "noncontig"
        prefix = 32 - bin(w).count("1")
        return ipaddress.IPv4Network(f"{addr}/{prefix}", strict=False)
    except ValueError:
        return "noncontig"


def _take_addr(toks: list[str], i: int, standard: bool):
    """Parse an address spec at toks[i]. Returns (network_or_None, next_i, ok)."""
    if i >= len(toks):
        return None, i, False
    t = toks[i]
    if t == "any":
        return None, i + 1, True
    if t == "host" and i + 1 < len(toks):
        return ipaddress.IPv4Network(f"{toks[i + 1]}/32"), i + 2, True
    if re.match(r"^\d+\.\d+\.\d+\.\d+$", t):
        if i + 1 < len(toks) and re.match(r"^\d+\.\d+\.\d+\.\d+$", toks[i + 1]):
            n = _wildcard_to_net(t, toks[i + 1])
            if n == "noncontig":
                return None, i + 2, False
            return n, i + 2, True
        if standard:
            return ipaddress.IPv4Network(f"{t}/32"), i + 1, True
    if t.startswith("object-group") or t == "addrgroup":
        return None, i + 2, False
    return None, i + 1, False


def _take_port(toks: list[str], i: int):
    """Parse an optional port operator. Returns (range_or_None, next_i, ok)."""
    if i >= len(toks):
        return None, i, True
    op = toks[i]
    if op == "eq" and i + 1 < len(toks):
        ports = []
        j = i + 1
        while j < len(toks) and _port(toks[j]) is not None:
            ports.append(_port(toks[j]))
            j += 1
        if len(ports) == 1:
            return (ports[0], ports[0]), j, True
        return None, j, False
    if op == "range" and i + 2 < len(toks):
        a, b = _port(toks[i + 1]), _port(toks[i + 2])
        if a is not None and b is not None:
            return (a, b), i + 3, True
        return None, i + 3, False
    if op == "gt" and i + 1 < len(toks) and _port(toks[i + 1]) is not None:
        return (_port(toks[i + 1]) + 1, 65535), i + 2, True
    if op == "lt" and i + 1 < len(toks) and _port(toks[i + 1]) is not None:
        return (0, _port(toks[i + 1]) - 1), i + 2, True
    if op == "neq":
        return None, i + 2, False
    return None, i, True


@dataclass
class AclEntry:
    acl: str
    action: str
    match: Match
    line: iosp.Line
    analysable: bool


def parse_ios_ace(acl: str, text: str, line: iosp.Line, standard: bool) -> AclEntry | None:
    toks = text.split()
    if toks and toks[0].isdigit():  # sequence number
        toks = toks[1:]
    if not toks or toks[0] not in ("permit", "deny"):
        return None
    action = toks[0]
    toks = [t for t in toks[1:] if t not in ("log", "log-input")]
    ok = True
    if standard:
        src, i, ok1 = _take_addr(toks, 0, True)
        m = Match(None, src, None, None, None)
        ok = ok1 and i == len(toks)
        m.complex = not ok
        return AclEntry(acl, action, m, line, ok)
    if not toks:
        return None
    proto = toks[0]
    src, i, ok1 = _take_addr(toks, 1, False)
    sport, i, ok2 = _take_port(toks, i)
    dst, i, ok3 = _take_addr(toks, i, False)
    dport, i, ok4 = _take_port(toks, i)
    leftover = toks[i:]
    ok = ok1 and ok2 and ok3 and ok4 and not leftover
    m = Match(proto, src, dst, sport, dport, complex=not ok)
    return AclEntry(acl, action, m, line, ok)


def collect_ios_acls(blocks: list[iosp.Block]) -> dict[str, list[AclEntry]]:
    acls: dict[str, list[AclEntry]] = {}
    for b in blocks:
        t = b.text
        m = re.match(r"^access-list (\d+) (.*)$", t)
        if m:
            num = int(m.group(1))
            standard = 1 <= num <= 99 or 1300 <= num <= 1999
            if m.group(2).startswith("remark"):
                continue
            e = parse_ios_ace(m.group(1), m.group(2), b.header, standard)
            if e:
                acls.setdefault(m.group(1), []).append(e)
            continue
        m = re.match(r"^ip access-list (standard|extended) (\S+)", t)
        if m:
            standard = m.group(1) == "standard"
            for c in b.children:
                if c.text.startswith("remark"):
                    continue
                e = parse_ios_ace(m.group(2), c.text, c, standard)
                if e:
                    acls.setdefault(m.group(2), []).append(e)
    return acls


def _ev(line: iosp.Line) -> str:
    return f"L{line.no}: {line.text}"


def audit_ios(text: str, snippet: bool | None = None) -> tuple[str, list[Finding]]:
    blocks = iosp.parse(text)
    host = iosp.hostname(blocks)
    F: list[Finding] = []
    if snippet is None:
        # A pasted fragment (just an ACL, just one interface) should not be
        # penalised for everything it does not contain.
        snippet = not (iosp.first(blocks, "hostname ") or iosp.first(blocks, "line "))

    def add(*a, **k):
        f = Finding(*a, **k)
        if snippet and f.id in ABSENCE_CHECKS:
            return
        F.append(f)

    has = lambda prefix: any(b.text.startswith(prefix) for b in blocks)  # noqa: E731
    lines_of = lambda prefix: [b.header for b in blocks if b.text.startswith(prefix)]  # noqa: E731

    # ---- credentials -------------------------------------------------------
    enable_pw = lines_of("enable password")
    enable_secret = [b.header for b in blocks
                     if re.match(r"^enable (algorithm-type \S+ )?secret\b", b.text)]
    if enable_pw and not enable_secret:
        add("IOS-001", "critical", "Privileged access protected by 'enable password'",
            "'enable password' is stored in clear text or as a reversible type 7 string. "
            "Anyone who sees the config (backup, screenshot, TFTP) gets full admin access.",
            [_ev(l) for l in enable_pw],
            ["no enable password", "enable algorithm-type scrypt secret <STRONG-PASSWORD>"],
            "credentials")
    elif enable_pw:
        add("IOS-001", "medium", "Legacy 'enable password' still present",
            "'enable secret' takes precedence, but the weak 'enable password' is still in the "
            "config and is often reused elsewhere.",
            [_ev(l) for l in enable_pw], ["no enable password"], "credentials")
    elif not enable_secret:
        add("IOS-002", "high", "No enable secret configured",
            "Privileged EXEC mode has no password, so anyone with line access is admin.",
            [], ["enable algorithm-type scrypt secret <STRONG-PASSWORD>"], "credentials")

    for l in enable_secret:
        if re.search(r"enable secret 5 |\$1\$", l.text):
            add("IOS-003", "low", "Enable secret uses MD5 (type 5)",
                "Type 5 hashes are crackable offline. Type 8 (PBKDF2) or type 9 (scrypt) is stronger.",
                [_ev(l)], ["enable algorithm-type scrypt secret <STRONG-PASSWORD>"], "credentials")

    for l in lines_of("username "):
        if re.search(r"\bpassword\b", l.text):
            weak7 = re.search(r"\bpassword 7\b", l.text)
            user = l.text.split()[1]
            add("IOS-004", "high" if weak7 else "critical",
                f"Local user '{user}' uses 'password' instead of 'secret'",
                "Type 7 passwords can be decoded instantly with free tools; type 0 is clear text."
                if weak7 else "This password is stored in clear text.",
                [_ev(l)],
                [f"no username {user}",
                 f"username {user} privilege 15 algorithm-type scrypt secret <STRONG-PASSWORD>"],
                "credentials")
        elif re.search(r"secret 5 |\$1\$", l.text):
            add("IOS-003", "low", f"User '{l.text.split()[1]}' secret uses MD5 (type 5)",
                "Prefer type 9 (scrypt).", [_ev(l)],
                [f"username {l.text.split()[1]} algorithm-type scrypt secret <STRONG-PASSWORD>"],
                "credentials")

    plain_line_pw = []
    for b in iosp.find(blocks, "line "):
        for c in b.children_with("password"):
            if not re.match(r"^password 7 ", c.text):
                plain_line_pw.append(c)
    if not has("service password-encryption") and (plain_line_pw or enable_pw):
        add("IOS-005", "low", "'service password-encryption' is not enabled",
            "Line and enable passwords are shown in clear text in the config. Type 7 is only "
            "obfuscation, but it stops shoulder-surfing and accidental disclosure.",
            [_ev(c) for c in plain_line_pw[:5]], ["service password-encryption"], "credentials")

    if not has("security passwords min-length"):
        add("IOS-006", "low", "No minimum password length enforced", "",
            [], ["security passwords min-length 10"], "credentials")

    # ---- management plane: lines --------------------------------------------
    vtys = iosp.find(blocks, "line vty")
    ssh_used = False
    for b in vtys:
        ti = b.child("transport input")
        ev = [_ev(b.header)]
        if ti is None:
            add("IOS-010", "high", f"'{b.text}' has no 'transport input' (may allow Telnet)",
                "On many IOS versions the default is 'transport input all', which includes "
                "unencrypted Telnet.", ev, [b.text, " transport input ssh"], "management")
        else:
            protos = ti.text.split()[2:]
            if "telnet" in protos or "all" in protos:
                add("IOS-011", "critical", f"Telnet allowed on '{b.text}'",
                    "Telnet sends usernames and passwords in clear text. Anyone on the path can "
                    "capture admin credentials.", ev + [_ev(ti)],
                    [b.text, " transport input ssh"], "management")
            if "ssh" in protos:
                ssh_used = True
        if b.has_child("no login"):
            add("IOS-012", "critical", f"'{b.text}' allows access with no login",
                "'no login' gives a shell to anyone who can reach the device.",
                ev + [_ev(b.child("no login"))], [b.text, " login local"], "management")
        if not b.has_child("access-class"):
            add("IOS-013", "medium", f"No 'access-class' restricting who can reach '{b.text}'",
                "Any IP address that can route to the device can try to log in. Restrict "
                "management to an admin subnet.", ev,
                ["ip access-list standard MGMT-ONLY", " permit <ADMIN-SUBNET> <WILDCARD>",
                 b.text, " access-class MGMT-ONLY in"], "management")
        et = b.child("exec-timeout")
        if et and re.match(r"^exec-timeout 0( 0)?$", et.text):
            add("IOS-014", "medium", f"Sessions on '{b.text}' never time out",
                "'exec-timeout 0 0' leaves abandoned admin sessions open forever.",
                [_ev(et)], [b.text, " exec-timeout 10 0"], "management")

    for b in iosp.find(blocks, "line con"):
        if not (b.has_child("login") or b.has_child("password")) and not has("aaa new-model"):
            add("IOS-015", "medium", "Console port has no password",
                "Anyone with physical access gets a CLI.", [_ev(b.header)],
                [b.text, " login local"], "management")
        et = b.child("exec-timeout")
        if et and re.match(r"^exec-timeout 0( 0)?$", et.text):
            add("IOS-014", "medium", "Console session never times out", "",
                [_ev(et)], [b.text, " exec-timeout 10 0"], "management")

    if ssh_used and not has("ip ssh version 2"):
        add("IOS-016", "medium", "SSH version 2 is not enforced",
            "SSHv1 has known cryptographic weaknesses.", [], ["ip ssh version 2"], "management")

    if vtys and not has("login block-for"):
        add("IOS-017", "low", "No login brute-force protection",
            "'login block-for' slows down password-guessing attacks.",
            [], ["login block-for 120 attempts 5 within 60"], "management")

    for l in lines_of("ip http server"):
        add("IOS-020", "high", "Plain HTTP management server enabled",
            "The web UI sends credentials unencrypted and has a long history of CVEs "
            "(e.g. CVE-2023-20198 on IOS XE). Disable it unless you need it.",
            [_ev(l)], ["no ip http server"], "management")
    for l in lines_of("ip http secure-server"):
        add("IOS-021", "low", "HTTPS management server enabled",
            "If you do not use the web UI, turn it off to shrink the attack surface.",
            [_ev(l)], ["no ip http secure-server"], "management")

    # ---- SNMP ---------------------------------------------------------------
    for l in lines_of("snmp-server community"):
        toks = l.text.split()
        comm = toks[2] if len(toks) > 2 else ""
        rest = toks[3:]
        if comm.lower() in ("public", "private", "cisco", "community", "snmp"):
            add("IOS-030", "critical", f"Default/guessable SNMP community '{comm}'",
                "Default communities are the first thing scanners try. With RW, an attacker can "
                "download or rewrite the whole config.", [_ev(l)],
                [f"no snmp-server community {comm}"], "snmp")
        if "RW" in [r.upper() for r in rest]:
            add("IOS-031", "high", "SNMP community with read-write access",
                "SNMP v1/v2c RW lets anyone who knows the string change the device.",
                [_ev(l)], [f"no snmp-server community {comm}"], "snmp")
        acl_given = [r for r in rest if r.upper() not in ("RO", "RW") and not r.startswith("view")]
        if not acl_given:
            add("IOS-032", "medium", "SNMP community not restricted by an ACL", "",
                [_ev(l)], ["ip access-list standard SNMP-MGRS", " permit host <NMS-IP>",
                           f"snmp-server community <NEW-STRING> RO SNMP-MGRS"], "snmp")
        add("IOS-033", "low", "SNMP v1/v2c in use (no encryption)",
            "Prefer SNMPv3 with authPriv.", [_ev(l)],
            ["snmp-server group ADMINS v3 priv",
             "snmp-server user <USER> ADMINS v3 auth sha <AUTH-PASS> priv aes 128 <PRIV-PASS>"],
            "snmp")

    # ---- legacy services ----------------------------------------------------
    legacy = {
        "service tcp-small-servers": "no service tcp-small-servers",
        "service udp-small-servers": "no service udp-small-servers",
        "service finger": "no service finger",
        "ip finger": "no ip finger",
        "service pad": "no service pad",
        "ip bootp server": "no ip bootp server",
        "ip source-route": "no ip source-route",
        "service config": "no service config",
    }
    for cmd, fix in legacy.items():
        for l in lines_of(cmd):
            add("IOS-040", "medium", f"Legacy/unsafe service enabled: '{cmd}'",
                "Unused services add attack surface and some leak information.",
                [_ev(l)], [fix], "services")

    # ---- logging / time / banner / aaa --------------------------------------
    if not has("logging host") and not re.search(r"^logging \d+\.\d+\.\d+\.\d+", text, re.M):
        add("IOS-050", "medium", "No remote syslog server",
            "If the device is compromised or reloads, local logs are lost. Send logs off-box.",
            [], ["logging host <SYSLOG-IP>", "logging trap informational"], "logging")
    if not has("service timestamps log"):
        add("IOS-051", "low", "Log messages have no timestamps", "",
            [], ["service timestamps log datetime msec localtime show-timezone"], "logging")
    if not has("ntp server"):
        add("IOS-052", "low", "No NTP server configured",
            "Without synced clocks, logs cannot be correlated during an incident.",
            [], ["ntp server <NTP-IP>"], "logging")
    if not (has("banner login") or has("banner motd")):
        add("IOS-053", "low", "No legal warning banner",
            "A login banner is often required to prosecute unauthorised access.",
            [], ["banner login ^ Authorized access only. Activity is monitored. ^"], "logging")
    if not has("aaa new-model"):
        add("IOS-054", "info", "AAA is not enabled",
            "Centralised AAA (TACACS+/RADIUS) gives per-user accounting. Fine for labs, "
            "recommended in production.", [], ["aaa new-model",
                                              "aaa authentication login default local"], "logging")

    # ---- switching ----------------------------------------------------------
    no_mode, dyn, native1, no_nonneg, no_psec = [], [], [], [], []
    for b in iosp.find(blocks, "interface "):
        if b.has_child("shutdown"):
            continue
        ch = b.child_lines()
        sw = [c for c in ch if c.startswith("switchport")]
        if not sw:
            continue
        mode = b.child("switchport mode")
        if mode is None:
            no_mode.append(b)
        elif "dynamic" in mode.text:
            dyn.append(b)
        elif "trunk" in mode.text:
            if not b.has_child("switchport trunk native vlan"):
                native1.append(b)
            if not b.has_child("switchport nonegotiate"):
                no_nonneg.append(b)
        elif "access" in mode.text and not b.has_child("switchport port-security"):
            no_psec.append(b)
    if no_mode or dyn:
        items = no_mode + dyn
        add("IOS-060", "medium", f"{len(items)} switchport(s) can negotiate trunking (DTP)",
            "Ports without an explicit 'switchport mode' (or set to dynamic) can be turned into a "
            "trunk by an attacker's PC, giving access to every VLAN (switch spoofing).",
            [_ev(b.header) for b in items[:8]],
            ["interface <PORT>", " switchport mode access", " switchport nonegotiate"], "switching")
    if native1:
        add("IOS-061", "medium", f"{len(native1)} trunk(s) use native VLAN 1",
            "Native VLAN 1 enables double-tagging VLAN-hopping attacks. Use an unused VLAN.",
            [_ev(b.header) for b in native1[:8]],
            ["vlan 999", " name NATIVE-UNUSED", "interface <TRUNK>",
             " switchport trunk native vlan 999"], "switching")
    if no_nonneg:
        add("IOS-062", "low", f"{len(no_nonneg)} trunk(s) still send DTP frames", "",
            [_ev(b.header) for b in no_nonneg[:8]],
            ["interface <TRUNK>", " switchport nonegotiate"], "switching")
    if no_psec:
        add("IOS-063", "low", f"{len(no_psec)} access port(s) without port-security",
            "Port-security limits MAC addresses per port and stops MAC-flooding attacks.",
            [_ev(b.header) for b in no_psec[:8]],
            ["interface <PORT>", " switchport port-security",
             " switchport port-security maximum 2",
             " switchport port-security violation restrict",
             " switchport port-security mac-address sticky"], "switching")

    # ---- ACLs ---------------------------------------------------------------
    acls = collect_ios_acls(blocks)
    for name, entries in acls.items():
        for idx, e in enumerate(entries):
            m = e.match
            if (e.action == "permit" and e.analysable and m.proto in ("ip", None)
                    and m.src is None and m.dst is None):
                add("IOS-070", "high", f"ACL '{name}' permits any traffic",
                    "Everything after this line is dead code and the ACL filters nothing it "
                    "reaches. If this is intentional (e.g. last line of an outbound ACL), "
                    "document it.", [_ev(e.line)], [f"! review ACL {name}; replace with explicit permits"],
                    "acl")
            for prev in entries[:idx]:
                if covers(prev.match, e.match):
                    if prev.action != e.action:
                        sev = "high" if (prev.action == "permit" and e.action == "deny") else "medium"
                        why = ("The deny below can never match, so the traffic you meant to block "
                               "is allowed." if sev == "high" else
                               "The permit below can never match, so that traffic is blocked.")
                    else:
                        sev, why = "low", "Redundant entry: an earlier line already matches all of it."
                    add("IOS-071", sev, f"Shadowed entry in ACL '{name}'", why,
                        [_ev(prev.line) + "   ← matches first", _ev(e.line) + "   ← never reached"],
                        [f"! reorder or remove the shadowed line in {name}"], "acl")
                    break

    return host, F


# --------------------------------------------------------------------------- #
# iptables
# --------------------------------------------------------------------------- #

RISKY_PORTS = {
    21: ("FTP", "high"), 23: ("Telnet", "critical"), 25: ("SMTP", "medium"),
    111: ("rpcbind", "high"), 135: ("MS-RPC", "high"), 139: ("NetBIOS", "high"),
    445: ("SMB", "high"), 1433: ("MS SQL", "high"), 2375: ("Docker API (no TLS)", "critical"),
    3306: ("MySQL", "high"), 3389: ("RDP", "high"), 5432: ("PostgreSQL", "high"),
    5900: ("VNC", "high"), 6379: ("Redis", "high"), 9200: ("Elasticsearch", "high"),
    11211: ("Memcached", "high"), 27017: ("MongoDB", "high"), 22: ("SSH", "medium"),
    161: ("SNMP", "high"), 69: ("TFTP", "high"), 5601: ("Kibana", "high"),
}


@dataclass
class IptRule:
    table: str
    chain: str
    target: str | None
    match: Match
    line: iosp.Line
    dports: list[tuple[int, int]] | None
    state: str | None


def _parse_ports(spec: str) -> list[tuple[int, int]] | None:
    out = []
    for part in spec.split(","):
        if ":" in part:
            a, b = part.split(":", 1)
            out.append((int(a or 0), int(b or 65535)))
        elif part.isdigit():
            out.append((int(part), int(part)))
        elif _port(part) is not None:
            out.append((_port(part), _port(part)))
        else:
            return None
    return out


def parse_iptables(text: str):
    policies: dict[tuple[str, str], tuple[str, iosp.Line]] = {}
    rules: list[IptRule] = []
    table = "filter"
    for no, raw in enumerate(text.splitlines(), start=1):
        s = raw.strip()
        if not s or s.startswith("#") or s == "COMMIT":
            continue
        if s.startswith("*"):
            table = s[1:]
            continue
        if s.startswith(":"):
            parts = s[1:].split()
            if len(parts) >= 2:
                policies[(table, parts[0])] = (parts[1], iosp.Line(no, s))
            continue
        if s.startswith("iptables "):
            s = s[len("iptables "):]
        try:
            toks = shlex.split(s)
        except ValueError:
            continue
        if not toks or toks[0] not in ("-A", "--append", "-I", "--insert"):
            continue
        chain = toks[1]
        proto = src = dst = iface = target = state = None
        dports = None
        complex_ = negated = False
        i = 2
        while i < len(toks):
            t = toks[i]
            nxt = toks[i + 1] if i + 1 < len(toks) else ""
            if t == "!":
                negated = True
                i += 1
                continue
            if t in ("-p", "--protocol"):
                proto = nxt.lower(); i += 2; continue
            if t in ("-s", "--source"):
                if "," in nxt:
                    complex_ = True
                else:
                    src = ipaddress.IPv4Network(nxt, strict=False)
                    if src.prefixlen == 0:
                        src = None
                i += 2; continue
            if t in ("-d", "--destination"):
                if "," in nxt:
                    complex_ = True
                else:
                    dst = ipaddress.IPv4Network(nxt, strict=False)
                    if dst.prefixlen == 0:
                        dst = None
                i += 2; continue
            if t in ("-i", "--in-interface"):
                iface = nxt; i += 2; continue
            if t in ("--dport", "--destination-port", "--dports", "--destination-ports"):
                dports = _parse_ports(nxt)
                if dports is None:
                    complex_ = True
                i += 2; continue
            if t in ("-j", "--jump"):
                target = nxt; i += 2
                # skip target options such as --log-prefix "x" / --reject-with
                while i < len(toks) and toks[i].startswith("--"):
                    i += 2
                continue
            if t in ("-m", "--match"):
                if nxt not in ("tcp", "udp", "multiport", "comment", "state", "conntrack"):
                    complex_ = True
                i += 2; continue
            if t in ("--state", "--ctstate"):
                state = nxt; complex_ = True; i += 2; continue
            if t == "--comment":
                i += 2; continue
            if t.startswith("-"):
                complex_ = True
                i += 2 if (nxt and not nxt.startswith("-")) else 1
                continue
            i += 1
        dport = dports[0] if dports and len(dports) == 1 else None
        if dports and len(dports) > 1:
            complex_ = True
        m = Match(proto, src, dst, None, dport, iface, complex_, negated)
        rules.append(IptRule(table, chain, target, m, iosp.Line(no, s), dports, state))
    return policies, rules


def audit_iptables(text: str) -> tuple[str, list[Finding]]:
    policies, rules = parse_iptables(text)
    F: list[Finding] = []

    def add(*a, **k):
        F.append(Finding(*a, **k))

    filt = [r for r in rules if r.table == "filter"]
    if not any(t == "filter" for (t, _) in policies) and not filt:
        add("IPT-000", "high", "No filter table rules found",
            "The host appears to have no firewall at all.", [],
            ["# see references/iptables-checks.md for a baseline ruleset"], "firewall")

    terminal = ("ACCEPT", "DROP", "REJECT")
    for chain in ("INPUT", "FORWARD"):
        pol = policies.get(("filter", chain))
        chain_rules = [r for r in filt if r.chain == chain]
        catch_all = any(r.target in ("DROP", "REJECT") and not r.match.complex and
                        r.match.proto is None and r.match.src is None and r.match.dst is None and
                        r.match.dport is None and r.match.iface is None for r in chain_rules)
        if pol and pol[0] == "ACCEPT" and not catch_all:
            add("IPT-001", "high" if chain == "INPUT" else "medium", f"{chain} chain default policy is ACCEPT",
                "Anything not explicitly blocked is allowed. Use a default-deny policy and "
                "permit only what you need.", [_ev(pol[1])],
                [f"iptables -P {chain} DROP"], "firewall")

    has_lo = any(r.match.iface == "lo" and r.target == "ACCEPT" for r in filt if r.chain == "INPUT")
    has_est = any(r.state and re.search(r"ESTABLISHED", r.state) and r.target == "ACCEPT"
                  for r in filt if r.chain == "INPUT")
    input_drop = policies.get(("filter", "INPUT"), ("ACCEPT",))[0] in ("DROP", "REJECT")
    if input_drop and not has_est:
        add("IPT-002", "low", "No rule accepting ESTABLISHED,RELATED traffic on INPUT",
            "Replies to connections this host opens (DNS, updates) will be dropped.",
            [], ["iptables -I INPUT 1 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"],
            "firewall")
    if input_drop and not has_lo:
        add("IPT-003", "low", "Loopback traffic is not explicitly accepted",
            "Many local services talk over 127.0.0.1 and will break.",
            [], ["iptables -I INPUT 1 -i lo -j ACCEPT"], "firewall")

    for r in filt:
        m = r.match
        if r.chain in ("INPUT", "FORWARD") and r.target == "ACCEPT" and not m.complex \
                and m.proto is None and m.src is None and m.dst is None \
                and m.dport is None and m.iface in (None,):
            add("IPT-010", "critical", f"Unconditional ACCEPT in {r.chain}",
                "This rule accepts every packet, so every rule after it is useless.",
                [_ev(r.line)], [f"# delete: iptables -D {r.chain} -j ACCEPT"], "firewall")
        if r.chain == "INPUT" and r.target == "ACCEPT" and r.dports and m.src is None \
                and r.state is None and not m.negated and m.iface != "lo":
            for lo, hi in r.dports:
                for port, (svc, sev) in RISKY_PORTS.items():
                    if lo <= port <= hi:
                        where = f" on {m.iface}" if m.iface else ""
                        add("IPT-020", sev, f"{svc} (port {port}) open to any source{where}",
                            "Restrict to trusted source addresses or a VPN. Exposed databases "
                            "and remote-admin services are a top cause of breaches. If this "
                            "interface only faces a trusted LAN, the risk is lower.",
                            [_ev(r.line)],
                            [f"iptables -R {r.chain} <RULE-NUM> -p {m.proto or 'tcp'} "
                             f"-s <TRUSTED-NET> --dport {port} -j ACCEPT"], "firewall")

    # shadowed rules
    chains: dict[str, list[IptRule]] = {}
    for r in filt:
        chains.setdefault(r.chain, []).append(r)
    for chain, rs in chains.items():
        for idx, r in enumerate(rs):
            if r.target not in terminal:
                continue
            for prev in rs[:idx]:
                if prev.target in terminal and covers(prev.match, r.match):
                    if prev.target != r.target:
                        sev = "high" if prev.target == "ACCEPT" else "medium"
                    else:
                        sev = "low"
                    add("IPT-030", sev, f"Shadowed rule in chain {chain}",
                        "An earlier rule matches every packet this rule would, so it never runs."
                        + (" The block you intended is not happening." if sev == "high" else ""),
                        [_ev(prev.line) + "   ← matches first", _ev(r.line) + "   ← never reached"],
                        ["# reorder (iptables -I) or delete the shadowed rule"], "firewall")
                    break

    if not any(r.target == "LOG" for r in filt):
        add("IPT-040", "low", "Dropped traffic is never logged",
            "Without logging you cannot see scans or attacks.", [],
            ['iptables -A INPUT -m limit --limit 5/min -j LOG --log-prefix "IPT-DROP: "'],
            "logging")
    return "linux-host", F


# --------------------------------------------------------------------------- #
# Driver
# --------------------------------------------------------------------------- #

def detect_platform(text: str) -> str | None:
    if re.search(r"^\*filter|^:INPUT |^-A (INPUT|FORWARD|OUTPUT)\b|^iptables ", text, re.M):
        return "iptables"
    if iosp.looks_like_ios(text):
        return "cisco-ios"
    return None


def audit_text(text: str, source: str = "<stdin>", platform: str | None = None,
               do_redact: bool = True, snippet: bool | None = None) -> Report:
    platform = platform or detect_platform(text)
    if platform == "cisco-ios":
        device, findings = audit_ios(text, snippet)
    elif platform == "iptables":
        device, findings = audit_iptables(text)
    else:
        raise ValueError("unrecognised config format (supported: Cisco IOS/IOS-XE, iptables-save)")
    if do_redact:
        for f in findings:
            f.evidence = [redact(e) for e in f.evidence]
    findings.sort(key=lambda f: (SEV_RANK[f.severity], f.id))
    return Report(source, platform, device, findings)


def render_md(reports: list[Report]) -> str:
    out = ["# Network Configuration Security Audit", ""]
    for r in reports:
        c = r.counts()
        out += [f"## {r.device} — `{r.source}` ({r.platform})", "",
                f"**Score: {r.score}/100 (grade {r.grade})** · "
                + " · ".join(f"{SEV_ICON[s]} {c[s]} {s}" for s in SEVERITIES if c[s]), ""]
        if not r.findings:
            out += ["No automated findings. Do the manual review checklist.", ""]
            continue
        out += ["| # | Severity | ID | Finding |", "|---|---|---|---|"]
        for i, f in enumerate(r.findings, 1):
            out.append(f"| {i} | {SEV_ICON[f.severity]} {f.severity} | {f.id} | {f.title} |")
        out.append("")
        for i, f in enumerate(r.findings, 1):
            out += [f"### {i}. {f.title}", f"`{f.id}` · {f.severity} · {f.category}", ""]
            if f.detail:
                out += [f.detail, ""]
            if f.evidence:
                out += ["Evidence:", "```"] + f.evidence + ["```", ""]
            if f.fix:
                out += ["Fix:", "```"] + f.fix + ["```", ""]
    return "\n".join(out)


def render_text(reports: list[Report]) -> str:
    out = []
    for r in reports:
        out.append(f"{r.source}: {r.device} [{r.platform}] score {r.score}/100 grade {r.grade}")
        for f in r.findings:
            out.append(f"  [{f.severity.upper():8}] {f.id} {f.title}")
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("configs", nargs="+", help="config file(s), or - for stdin")
    ap.add_argument("--format", choices=["md", "json", "text"], default="md")
    ap.add_argument("--platform", choices=["cisco-ios", "iptables"])
    ap.add_argument("--fail-on", choices=SEVERITIES[:-1],
                    help="exit 1 if any finding at or above this severity")
    ap.add_argument("--no-redact", action="store_true", help="show secrets in evidence")
    ap.add_argument("--snippet", action="store_true", default=None,
                    help="input is a partial config: skip 'X is missing' checks "
                         "(auto-detected when there is no hostname/line section)")
    ap.add_argument("--full", dest="snippet", action="store_false",
                    help="force full-config checks even if it looks like a snippet")
    ap.add_argument("--redact-only", action="store_true",
                    help="print a sanitized copy of the config and exit")
    a = ap.parse_args(argv)

    reports = []
    for path in a.configs:
        try:
            text = sys.stdin.read() if path == "-" else Path(path).read_text(errors="replace")
        except OSError as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
        if a.redact_only:
            print(redact(text))
            continue
        try:
            reports.append(audit_text(text, path, a.platform, not a.no_redact, a.snippet))
        except ValueError as e:
            print(f"error: {path}: {e}", file=sys.stderr)
            return 2
    if a.redact_only:
        return 0

    if a.format == "json":
        print(json.dumps([{**{k: v for k, v in asdict(r).items() if k != "findings"},
                           "score": r.score, "grade": r.grade, "counts": r.counts(),
                           "findings": [asdict(f) for f in r.findings]} for r in reports],
                         indent=2))
    elif a.format == "text":
        print(render_text(reports))
    else:
        print(render_md(reports))

    if a.fail_on:
        limit = SEV_RANK[a.fail_on]
        if any(SEV_RANK[f.severity] <= limit for r in reports for f in r.findings):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
