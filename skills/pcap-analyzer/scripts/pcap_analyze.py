#!/usr/bin/env python3
"""pcap_analyze: turn a packet capture into a security story. No Wireshark needed.

Reads .pcap and .pcapng (Ethernet, 802.1Q VLAN, Linux cooked v1/v2, raw IP,
BSD loopback) and reports:

  * what happened: duration, protocols, top talkers, conversations, DNS
    lookups, HTTP requests, TLS server names (SNI)
  * what looks wrong: cleartext credentials (FTP, Telnet, POP3, IMAP, SMTP AUTH,
    HTTP Basic, HTTP form posts, SNMP communities), port scans and ping
    sweeps, ARP spoofing, DNS tunnelling / DGA-like lookups, C2-style
    beaconing, executable downloads over HTTP, large uploads to the Internet
  * how to verify: a Wireshark display filter for every finding

Usage
  python pcap_analyze.py capture.pcapng [--format md|json] [--show-secrets]
                         [--fail-on high] [--top 10]

Exit codes: 0 ok · 1 findings at/above --fail-on · 2 unreadable file.
Standard library only, Python 3.10+.
"""

from __future__ import annotations

import argparse
import base64
import ipaddress
import json
import math
import re
import statistics
import struct
import sys
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path
from urllib.parse import parse_qsl

SEVERITIES = ["critical", "high", "medium", "low", "info"]
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
SEV_ICON = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵", "info": "⚪"}

PORT_NAMES = {
    20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    67: "DHCP", 68: "DHCP", 69: "TFTP", 80: "HTTP", 88: "Kerberos", 110: "POP3",
    123: "NTP", 135: "MS-RPC", 137: "NetBIOS-NS", 138: "NetBIOS-DGM",
    139: "NetBIOS-SSN", 143: "IMAP", 161: "SNMP", 162: "SNMP-trap", 389: "LDAP",
    443: "HTTPS", 445: "SMB", 465: "SMTPS", 514: "Syslog", 546: "DHCPv6",
    547: "DHCPv6", 587: "SMTP-submission", 636: "LDAPS", 993: "IMAPS",
    995: "POP3S", 1433: "MSSQL", 1900: "SSDP", 3306: "MySQL", 3389: "RDP",
    5060: "SIP", 5353: "mDNS", 5355: "LLMNR", 5432: "PostgreSQL", 5900: "VNC",
    6379: "Redis", 8080: "HTTP-alt", 8443: "HTTPS-alt", 27017: "MongoDB",
}
CLEARTEXT_SERVICES = {21: "FTP", 23: "Telnet", 69: "TFTP", 110: "POP3", 143: "IMAP",
                      161: "SNMP", 512: "rexec", 513: "rlogin", 514: "rsh", 5900: "VNC"}
# Plain .js is left out on purpose: every website loads JavaScript.
EXEC_EXT = re.compile(r"\.(exe|dll|scr|ps1|hta|vbs|vbe|jse|jar|bat|cmd|msi|lnk|iso|"
                      r"img|apk|elf|bin|sh)(\?|$)", re.I)
SHELL_BANNER = re.compile(rb"Microsoft Windows (XP )?\[Version [\d.]+\]|\(C\) Copyright 1985-20\d\d "
                          rb"Microsoft Corp|uid=\d+\(\w+\) gid=\d+|Microsoft Corporation\. All rights "
                          rb"reserved\.\r?\n\r?\nC:\\\\")
# Metasploit block_api x86 stub (fc e8 8x 00 00 00 60 89 e5 31 ?? 64 8b ?? 30)
SHELLCODE = re.compile(rb"\xfc\xe8[\x80-\x8f]\x00\x00\x00\x60\x89\xe5\x31[\xc0\xd2\xdb]\x64\x8b[\x50\x52\x58]\x30")
RISKY_CT = {"application/x-shockwave-flash": "Flash (classic exploit-kit payload)",
            "application/x-msdownload": "Windows executable",
            "application/x-dosexec": "Windows executable",
            "application/x-msdos-program": "Windows executable",
            "application/hta": "HTML application (HTA)",
            "application/java-archive": "Java archive",
            "application/x-java-archive": "Java archive",
            "application/vnd.ms-cab-compressed": "Windows cabinet"}
ABUSED_TLDS = {"top", "xyz", "click", "gq", "tk", "ml", "cf", "ga", "work", "zip", "mov", "rest",
               "country", "kim", "loan", "racing", "download", "stream", "bid", "win", "date",
               "review", "party", "trade", "cricket", "science", "accountant", "faith", "icu",
               "buzz", "monster", "cyou", "sbs", "cfd"}
HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ",
                b"PATCH ", b"CONNECT ")
PASS_KEYS = re.compile(r"pass|pwd|passwd|password|secret|pin$|token", re.I)
USER_KEYS = re.compile(r"user|login|email|uname|account|^id$|name", re.I)


# --------------------------------------------------------------------------- #
# File readers
# --------------------------------------------------------------------------- #

class CaptureError(Exception):
    pass


def read_capture(path: str):
    """Yield (timestamp, linktype, frame_bytes) from a pcap or pcapng file."""
    data = Path(path).read_bytes()
    if len(data) < 24:
        raise CaptureError("file too small to be a capture")
    magic = data[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):
        yield from _read_pcap(data)
    elif magic == b"\x0a\x0d\x0d\x0a":
        yield from _read_pcapng(data)
    elif data[:2] == b"\x1f\x8b":
        raise CaptureError("file is gzip-compressed; decompress it first (gunzip)")
    else:
        raise CaptureError("not a pcap/pcapng file (unknown magic number)")


def _read_pcap(data: bytes):
    magic = data[:4]
    endian = "<" if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
    nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
    linktype = struct.unpack(endian + "I", data[20:24])[0] & 0x0FFFFFFF
    div = 1e9 if nano else 1e6
    off = 24
    hdr = struct.Struct(endian + "IIII")
    while off + 16 <= len(data):
        sec, frac, caplen, _orig = hdr.unpack_from(data, off)
        off += 16
        if caplen > 0x4000000 or off + caplen > len(data):
            break  # truncated capture: stop cleanly
        yield sec + frac / div, linktype, data[off:off + caplen]
        off += caplen


def _read_pcapng(data: bytes):
    off = 0
    endian = "<"
    ifaces: list[tuple[int, float]] = []  # (linktype, ticks per second)
    while off + 12 <= len(data):
        btype = struct.unpack_from(endian + "I", data, off)[0]
        if btype == 0x0A0D0D0A:  # Section Header Block: byte order may change
            bom = data[off + 8:off + 12]
            endian = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
            ifaces = []
        blen = struct.unpack_from(endian + "I", data, off + 4)[0]
        if blen < 12 or off + blen > len(data):
            break
        body = data[off + 8:off + blen - 4]
        if btype == 1 and len(body) >= 8:  # Interface Description Block
            link = struct.unpack_from(endian + "H", body, 0)[0]
            tsres = 1e6
            o = 8
            while o + 4 <= len(body):
                code, olen = struct.unpack_from(endian + "HH", body, o)
                if code == 0:
                    break
                if code == 9 and olen >= 1:
                    v = body[o + 4]
                    tsres = float(2 ** (v & 0x7F)) if v & 0x80 else float(10 ** v)
                o += 4 + ((olen + 3) & ~3)
            ifaces.append((link, tsres))
        elif btype == 6 and len(body) >= 20:  # Enhanced Packet Block
            ifid, hi, lo, caplen, _orig = struct.unpack_from(endian + "IIIII", body, 0)
            if ifid < len(ifaces):
                link, res = ifaces[ifid]
                yield ((hi << 32) | lo) / res, link, body[20:20 + caplen]
        elif btype == 3 and len(body) >= 4:  # Simple Packet Block
            if ifaces:
                orig = struct.unpack_from(endian + "I", body, 0)[0]
                yield 0.0, ifaces[0][0], body[4:4 + orig]
        elif btype == 2 and len(body) >= 20:  # obsolete Packet Block
            ifid, _drops, hi, lo, caplen, _orig = struct.unpack_from(endian + "HHIIII", body, 0)
            if ifid < len(ifaces):
                link, res = ifaces[ifid]
                yield ((hi << 32) | lo) / res, link, body[20:20 + caplen]
        off += blen


# --------------------------------------------------------------------------- #
# Decoding
# --------------------------------------------------------------------------- #

@dataclass
class Pkt:
    no: int
    ts: float
    length: int
    src_mac: str | None = None
    dst_mac: str | None = None
    l3: str | None = None          # "IPv4" | "IPv6" | "ARP" | other ethertype name
    src: str | None = None
    dst: str | None = None
    proto: str | None = None       # "TCP" | "UDP" | "ICMP" | "ICMPv6" | other
    sport: int | None = None
    dport: int | None = None
    flags: int = 0                 # TCP flags
    payload: bytes = b""
    icmp_type: int | None = None
    arp: tuple | None = None       # (op, sha, spa, tha, tpa)


def _mac(b: bytes) -> str:
    return ":".join(f"{x:02x}" for x in b)


ETHERTYPES = {0x0800: "IPv4", 0x86DD: "IPv6", 0x0806: "ARP", 0x8035: "RARP",
              0x888E: "EAPOL", 0x88CC: "LLDP", 0x8863: "PPPoE-D", 0x8864: "PPPoE-S"}


def decode(no: int, ts: float, link: int, f: bytes) -> Pkt:
    p = Pkt(no, ts, len(f))
    etype = None
    off = 0
    if link == 1:  # Ethernet
        if len(f) < 14:
            return p
        p.dst_mac, p.src_mac = _mac(f[0:6]), _mac(f[6:12])
        etype = struct.unpack_from("!H", f, 12)[0]
        off = 14
        while etype in (0x8100, 0x88A8) and len(f) >= off + 4:
            etype = struct.unpack_from("!H", f, off + 2)[0]
            off += 4
        if etype < 0x0600:  # 802.3 length field (STP, CDP, ...)
            p.l3 = "802.3/LLC"
            return p
    elif link in (0, 108):  # BSD loopback / OpenBSD loop
        if len(f) < 4:
            return p
        fam = struct.unpack_from("<I", f, 0)[0]
        if fam > 0xFFFF:
            fam = struct.unpack_from(">I", f, 0)[0]
        etype = 0x0800 if fam == 2 else 0x86DD if fam in (10, 24, 28, 30) else None
        off = 4
    elif link in (101, 12, 14, 228):  # raw IP
        etype = 0x0800 if f and f[0] >> 4 == 4 else 0x86DD
    elif link == 229:
        etype = 0x86DD
    elif link == 113:  # Linux cooked v1
        if len(f) < 16:
            return p
        etype = struct.unpack_from("!H", f, 14)[0]
        off = 16
    elif link == 276:  # Linux cooked v2
        if len(f) < 20:
            return p
        etype = struct.unpack_from("!H", f, 0)[0]
        off = 20
    else:
        p.l3 = f"linktype-{link}"
        return p

    p.l3 = ETHERTYPES.get(etype, f"0x{etype:04x}" if etype is not None else None)
    if etype == 0x0806 and len(f) >= off + 28:
        op = struct.unpack_from("!H", f, off + 6)[0]
        p.arp = (op, _mac(f[off + 8:off + 14]), str(ipaddress.IPv4Address(f[off + 14:off + 18])),
                 _mac(f[off + 18:off + 24]), str(ipaddress.IPv4Address(f[off + 24:off + 28])))
        return p
    l4 = None
    if etype == 0x0800 and len(f) >= off + 20:
        ihl = (f[off] & 0x0F) * 4
        total = struct.unpack_from("!H", f, off + 2)[0]
        frag = struct.unpack_from("!H", f, off + 6)[0] & 0x1FFF
        l4 = f[off + 9]
        p.src = str(ipaddress.IPv4Address(f[off + 12:off + 16]))
        p.dst = str(ipaddress.IPv4Address(f[off + 16:off + 20]))
        end = off + total if total >= ihl and off + total <= len(f) else len(f)
        off += ihl
        if frag:  # not the first fragment: no L4 header here
            p.proto = {6: "TCP", 17: "UDP", 1: "ICMP"}.get(l4, str(l4))
            return p
        f = f[:end]
    elif etype == 0x86DD and len(f) >= off + 40:
        l4 = f[off + 6]
        p.src = str(ipaddress.IPv6Address(f[off + 8:off + 24]))
        p.dst = str(ipaddress.IPv6Address(f[off + 24:off + 40]))
        plen = struct.unpack_from("!H", f, off + 4)[0]
        end = off + 40 + plen if off + 40 + plen <= len(f) else len(f)
        f = f[:end]
        off += 40
        hops = 0
        while l4 in (0, 43, 60, 44) and len(f) >= off + 8 and hops < 8:
            if l4 == 44:
                if struct.unpack_from("!H", f, off + 2)[0] & 0xFFF8:
                    p.proto = "IPv6-frag"
                    return p
                l4, off = f[off], off + 8
            else:
                l4, off = f[off], off + (f[off + 1] + 1) * 8
            hops += 1
    else:
        return p

    if l4 == 6 and len(f) >= off + 20:
        p.proto = "TCP"
        p.sport, p.dport = struct.unpack_from("!HH", f, off)
        doff = (f[off + 12] >> 4) * 4
        p.flags = f[off + 13]
        p.payload = f[off + doff:]
    elif l4 == 17 and len(f) >= off + 8:
        p.proto = "UDP"
        p.sport, p.dport = struct.unpack_from("!HH", f, off)
        p.payload = f[off + 8:]
    elif l4 == 1 and len(f) >= off + 2:
        p.proto, p.icmp_type = "ICMP", f[off]
    elif l4 == 58 and len(f) >= off + 2:
        p.proto, p.icmp_type = "ICMPv6", f[off]
    elif l4 is not None:
        p.proto = {2: "IGMP", 47: "GRE", 50: "ESP", 51: "AH", 89: "OSPF", 112: "VRRP",
                   132: "SCTP"}.get(l4, f"ip-proto-{l4}")
    return p


# --------------------------------------------------------------------------- #
# Application-layer parsers
# --------------------------------------------------------------------------- #

def _dns_name(msg: bytes, off: int, depth: int = 0) -> tuple[str, int]:
    labels, jumped, end = [], False, off
    while off < len(msg) and depth < 20:
        ln = msg[off]
        if ln == 0:
            off += 1
            break
        if ln & 0xC0 == 0xC0:
            if off + 1 >= len(msg):
                break
            ptr = ((ln & 0x3F) << 8) | msg[off + 1]
            if not jumped:
                end = off + 2
            jumped, off, depth = True, ptr, depth + 1
            continue
        labels.append(msg[off + 1:off + 1 + ln].decode("ascii", "replace"))
        off += 1 + ln
    return ".".join(labels), (end if jumped else off)


QTYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA",
          33: "SRV", 65: "HTTPS", 255: "ANY", 252: "AXFR"}


def parse_dns(msg: bytes):
    """Return dict(id, qr, rcode, questions[(name,type)], answers[(name,type,data)]) or None."""
    if len(msg) < 12:
        return None
    tid, flags, qd, an = struct.unpack_from("!HHHH", msg, 0)
    if qd > 50 or an > 200:
        return None
    off, qs, ans = 12, [], []
    try:
        for _ in range(qd):
            name, off = _dns_name(msg, off)
            qtype = struct.unpack_from("!H", msg, off)[0]
            off += 4
            qs.append((name, QTYPES.get(qtype, str(qtype))))
        for _ in range(an):
            name, off = _dns_name(msg, off)
            rtype, _cls, _ttl, rdlen = struct.unpack_from("!HHIH", msg, off)
            off += 10
            rd = msg[off:off + rdlen]
            if rtype == 1 and rdlen == 4:
                val = str(ipaddress.IPv4Address(rd))
            elif rtype == 28 and rdlen == 16:
                val = str(ipaddress.IPv6Address(rd))
            elif rtype in (5, 2, 12):
                val = _dns_name(msg, off)[0]
            else:
                val = ""
            ans.append((name, QTYPES.get(rtype, str(rtype)), val))
            off += rdlen
    except (struct.error, IndexError, ValueError):
        pass
    if not qs:
        return None
    return {"id": tid, "qr": bool(flags & 0x8000), "rcode": flags & 0xF,
            "questions": qs, "answers": ans}


def parse_tls_sni(payload: bytes) -> str | None:
    """Server name from a TLS ClientHello in one TCP segment, else None."""
    if len(payload) < 43 or payload[0] != 0x16 or payload[5] != 0x01:
        return None
    try:
        o = 9 + 2 + 32  # record hdr(5) + hs hdr(4) + version + random
        o += 1 + payload[o]                                   # session id
        o += 2 + struct.unpack_from("!H", payload, o)[0]      # cipher suites
        o += 1 + payload[o]                                   # compression
        ext_end = o + 2 + struct.unpack_from("!H", payload, o)[0]
        o += 2
        while o + 4 <= min(ext_end, len(payload)):
            etype, elen = struct.unpack_from("!HH", payload, o)
            if etype == 0 and elen >= 5:
                nlen = struct.unpack_from("!H", payload, o + 7)[0]
                return payload[o + 9:o + 9 + nlen].decode("ascii", "replace")
            o += 4 + elen
    except (struct.error, IndexError):
        return None
    return None


def parse_http_request(payload: bytes):
    if not payload.startswith(HTTP_METHODS):
        return None
    head, _, body = payload.partition(b"\r\n\r\n")
    lines = head.decode("latin-1", "replace").split("\r\n")
    parts = lines[0].split(" ")
    if len(parts) < 2:
        return None
    headers = {}
    for l in lines[1:]:
        k, _, v = l.partition(":")
        headers[k.strip().lower()] = v.strip()
    return {"method": parts[0], "uri": parts[1], "headers": headers, "body": body}


def parse_snmp_community(payload: bytes):
    """Return (version, community) for SNMPv1/v2c, else None. Minimal BER."""
    try:
        if payload[0] != 0x30:
            return None
        o = 1
        o += 1 + (payload[o] & 0x7F) if payload[o] & 0x80 else 1
        if payload[o] != 0x02 or payload[o + 1] != 1:
            return None
        ver = payload[o + 2]
        o += 3
        if payload[o] != 0x04 or ver not in (0, 1):
            return None
        ln = payload[o + 1]
        return ("v1" if ver == 0 else "v2c"), payload[o + 2:o + 2 + ln].decode("latin-1")
    except IndexError:
        return None


def entropy(s: str) -> float:
    if not s:
        return 0.0
    c = Counter(s)
    n = len(s)
    return -sum(v / n * math.log2(v / n) for v in c.values())


def base_domain(name: str) -> str:
    parts = name.rstrip(".").lower().split(".")
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in (
            "co", "com", "net", "org", "gov", "ac", "edu", "ne", "or"):
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24",
                                               "203.0.113.0/24", "2001:db8::/32")]


def is_private(ip: str) -> bool:
    """Private/LAN address? Documentation ranges count as public (they stand in for it)."""
    try:
        a = ipaddress.ip_address(ip)
        if any(a.version == n.version and a in n for n in DOC_NETS):
            return False
        return a.is_private or a.is_link_local or a.is_multicast or a.is_loopback
    except ValueError:
        return True


def mask(secret: str, show: bool) -> str:
    if show or not secret:
        return secret
    return secret[0] + "•" * min(len(secret) - 1, 8) + f" ({len(secret)} chars)"


# --------------------------------------------------------------------------- #
# Analysis
# --------------------------------------------------------------------------- #

@dataclass
class Finding:
    id: str
    severity: str
    title: str
    detail: str
    evidence: list[str] = field(default_factory=list)
    wireshark: str = ""


@dataclass
class Flow:
    proto: str
    client: str
    cport: int
    server: str
    sport: int
    first: float
    last: float
    pkts: int = 0
    c2s: int = 0
    s2c: int = 0
    syn: bool = False
    synack: bool = False
    rst: bool = False
    first_no: int = 0
    client_data: bytearray = field(default_factory=bytearray)


def _fmt_ts(t: float, t0: float) -> str:
    return f"+{t - t0:.3f}s"


def analyze(path: str, show_secrets: bool = False, top: int = 10,
            upload_mb: float = 5.0) -> dict:
    packets = 0
    total_bytes = 0
    t_first = t_last = None
    links = Counter()
    l3 = Counter()
    l4 = Counter()
    apps = Counter()
    talkers_tx = Counter()
    talkers_rx = Counter()
    flows: dict[tuple, Flow] = {}
    dns_queries = Counter()
    dns_by_client = defaultdict(Counter)
    nxdomain = defaultdict(set)
    dns_names_by_base = defaultdict(set)
    dns_types = Counter()
    resolved: dict[str, set] = defaultdict(set)
    http_reqs = []
    sni = Counter()
    ua = Counter()
    creds = []
    snmp = []
    arp_claims = defaultdict(lambda: defaultdict(list))  # ip -> mac -> [pkt no]
    arp_ops = Counter()
    syn_targets = defaultdict(lambda: defaultdict(set))   # src -> dst -> ports
    syn_ports_hosts = defaultdict(lambda: defaultdict(set))  # src -> port -> hosts
    syn_first = {}
    open_ports = defaultdict(set)
    ping_targets = defaultdict(set)
    exec_downloads = []
    mz_seen = []
    smtp_state: dict[tuple, list] = {}
    answered = set()                                     # (client, server, port) that got SYN/ACK
    shells = {}                                          # flow key -> (pkt no, kind, sample)
    risky_responses = []                                 # (no, server, client, content-type)
    http_hosts = Counter()
    query_tokens = defaultdict(set)                      # random token -> hosts
    php_posts = defaultdict(list)                        # (host, path) -> [query]
    routed_macs = defaultdict(list)                      # src MAC of packets from public IPs
    arp_sender_ips = defaultdict(set)                    # MAC -> IPs it used as ARP sender
    findings: list[Finding] = []

    for i, (ts, link, frame) in enumerate(read_capture(path), start=1):
        packets += 1
        total_bytes += len(frame)
        links[link] += 1
        if ts:
            t_first = ts if t_first is None else min(t_first, ts)
            t_last = ts if t_last is None else max(t_last, ts)
        p = decode(i, ts, link, frame)
        if p.l3:
            l3[p.l3] += 1
        if p.arp:
            op, sha, spa, tha, tpa = p.arp
            arp_ops["request" if op == 1 else "reply" if op == 2 else str(op)] += 1
            if spa != "0.0.0.0":
                arp_sender_ips[sha].add(spa)
            if op == 2 or (op == 1 and spa == tpa):  # replies and gratuitous ARP
                if spa != "0.0.0.0":
                    arp_claims[spa][sha].append(i)
            continue
        if not p.src:
            continue
        if p.src_mac and p.l3 == "IPv4" and ipaddress.ip_address(p.src).is_global:
            routed_macs[p.src_mac].append(i)  # who delivers Internet traffic: should be the router
        talkers_tx[p.src] += p.length
        talkers_rx[p.dst] += p.length
        if p.proto:
            l4[p.proto] += 1
        if p.proto in ("ICMP", "ICMPv6"):
            if p.icmp_type in (8, 128):
                ping_targets[p.src].add(p.dst)
            continue
        if p.sport is None:
            continue

        # ---- flows -----------------------------------------------------------
        a, b = (p.src, p.sport), (p.dst, p.dport)
        key = (p.proto, *sorted([a, b]))
        fl = flows.get(key)
        syn_only = p.proto == "TCP" and p.flags & 0x02 and not p.flags & 0x10
        if fl is None:
            if p.proto == "TCP" and p.flags & 0x12 == 0x12:  # SYN/ACK first: server is src
                fl = Flow(p.proto, p.dst, p.dport, p.src, p.sport, ts, ts, first_no=i)
            elif p.proto in ("TCP", "UDP") and p.sport < 1024 <= p.dport and p.sport in PORT_NAMES:
                fl = Flow(p.proto, p.dst, p.dport, p.src, p.sport, ts, ts, first_no=i)
            else:
                fl = Flow(p.proto, p.src, p.sport, p.dst, p.dport, ts, ts, first_no=i)
            flows[key] = fl
        fl.pkts += 1
        fl.last = ts
        to_server = (p.src, p.sport) == (fl.client, fl.cport)
        if to_server:
            fl.c2s += len(p.payload)
            if len(fl.client_data) < 4096 and p.payload:
                fl.client_data += p.payload[:4096 - len(fl.client_data)]
        else:
            fl.s2c += len(p.payload)
        if syn_only:
            fl.syn = True
            syn_targets[p.src][p.dst].add(p.dport)
            syn_ports_hosts[p.src][p.dport].add(p.dst)
            syn_first.setdefault(p.src, i)
        if p.proto == "TCP" and p.flags & 0x12 == 0x12:
            fl.synack = True
            open_ports[p.src].add(p.sport)
            answered.add((p.dst, p.src, p.sport))
        if p.proto == "TCP" and p.flags & 0x04:
            fl.rst = True
        svc_port = fl.sport
        apps[PORT_NAMES.get(svc_port, f"{fl.proto}/{svc_port}" if svc_port < 49152 else
                            f"{fl.proto}/high-port")] += 1
        pl = p.payload
        if not pl:
            continue
        if (key, "shellcode") not in shells and SHELLCODE.search(pl):
            shells[(key, "shellcode")] = (i, f"{p.src} → {p.dst}:{p.dport}")
        if (key, "shell") not in shells and fl.sport not in (22, 23):
            m = SHELL_BANNER.search(pl)
            if m:
                shells[(key, "shell")] = (i, f"{p.src}:{p.sport} → {p.dst}:{p.dport} · "
                                          + m.group(0).decode("latin-1")[:50])

        # ---- DNS -------------------------------------------------------------
        if 53 in (p.sport, p.dport) or 5353 in (p.sport, p.dport):
            msg = pl[2:] if p.proto == "TCP" else pl
            d = parse_dns(msg)
            if d:
                for name, qt in d["questions"]:
                    if not d["qr"]:
                        dns_queries[name] += 1
                        dns_by_client[p.src][name] += 1
                        dns_types[qt] += 1
                        if name and "." in name and not name.endswith((".arpa", ".local")):
                            dns_names_by_base[base_domain(name)].add(name.lower())
                    elif d["rcode"] == 3:
                        nxdomain[p.dst].add(name)
                for name, rt, val in d["answers"]:
                    if rt in ("A", "AAAA") and val:
                        resolved[val].add(d["questions"][0][0])
            continue

        # ---- TLS SNI ---------------------------------------------------------
        if p.proto == "TCP" and pl[0] == 0x16:
            name = parse_tls_sni(pl)
            if name:
                sni[name] += 1
                continue

        # ---- HTTP ------------------------------------------------------------
        if p.proto == "TCP":
            req = parse_http_request(pl)
            if req:
                host = req["headers"].get("host", p.dst).split(":")[0].lower()
                http_reqs.append((i, p.src, host, req["method"], req["uri"][:120]))
                http_hosts[host] += 1
                uri_path, _, query = req["uri"].partition("?")
                for _k, v in (parse_qsl(query) if req["method"] == "POST" else []):
                    if 8 <= len(v) <= 40 and re.fullmatch(r"[A-Za-z0-9]+", v) and \
                            re.search(r"\d", v) and re.search(r"[a-z]", v) and entropy(v) >= 3.0:
                        query_tokens[v].add(host)
                if req["method"] == "POST" and uri_path.lower().endswith(".php") and query:
                    php_posts[(host, uri_path)].append(query)
                if "user-agent" in req["headers"]:
                    ua[req["headers"]["user-agent"][:100]] += 1
                auth = req["headers"].get("authorization", "")
                if auth.lower().startswith("basic "):
                    try:
                        user, _, pw = base64.b64decode(auth[6:].strip()).decode(
                            "latin-1").partition(":")
                    except (ValueError, UnicodeError):
                        user, pw = "?", ""
                    creds.append(("HTTP Basic auth", i, p.src, f"{host}", user,
                                  mask(pw, show_secrets), "http.authorization"))
                if req["method"] == "POST" and req["body"]:
                    fields = dict(parse_qsl(req["body"][:2000].decode("latin-1", "replace")))
                    pw_keys = [k for k in fields if PASS_KEYS.search(k)]
                    if pw_keys:
                        user = next((v for k, v in fields.items() if USER_KEYS.search(k)), "?")
                        creds.append(("HTTP form login", i, p.src, f"{host}{req['uri'][:60]}",
                                      user, mask(fields[pw_keys[0]], show_secrets),
                                      'http.request.method == "POST" && http.file_data '
                                      'contains "pass"'))
                if EXEC_EXT.search(uri_path):
                    exec_downloads.append((i, p.src, host, req["uri"][:120]))
                continue
            if pl.startswith(b"HTTP/"):
                if b"\r\n\r\nMZ" in pl[:1500]:
                    mz_seen.append((i, p.src, p.dst))
                m = re.search(rb"\r\ncontent-type:\s*([\w.+/-]+)", pl[:1500], re.I)
                if m and m.group(1).decode().lower() in RISKY_CT:
                    risky_responses.append((i, p.src, p.dst, m.group(1).decode().lower()))
                continue

        # ---- cleartext logins ------------------------------------------------
        port = fl.sport
        if p.proto == "TCP" and to_server and port in (21, 110, 143, 25, 587):
            text = pl.decode("latin-1", "replace")
            for line in text.split("\r\n"):
                s = line.strip()
                if port in (21, 110):
                    m = re.match(r"^(USER|PASS)\s+(.*)$", s, re.I)
                    if m:
                        proto_name = "FTP" if port == 21 else "POP3"
                        state = smtp_state.setdefault(key, [proto_name, "?", None, i])
                        if m.group(1).upper() == "USER":
                            state[1] = m.group(2)
                        else:
                            state[2] = m.group(2)
                elif port == 143:
                    m = re.match(r"^\S+\s+LOGIN\s+(\S+)\s+(\S+)", s, re.I)
                    if m:
                        creds.append(("IMAP LOGIN", i, p.src, p.dst, m.group(1).strip('"'),
                                      mask(m.group(2).strip('"'), show_secrets),
                                      'imap.request contains "LOGIN"'))
                else:  # SMTP AUTH
                    st = smtp_state.get(key)
                    m = re.match(r"^AUTH\s+(PLAIN|LOGIN)\s*(\S*)$", s, re.I)
                    if m:
                        if m.group(1).upper() == "PLAIN" and m.group(2):
                            try:
                                parts = base64.b64decode(m.group(2)).split(b"\x00")
                                creds.append(("SMTP AUTH PLAIN", i, p.src, p.dst,
                                              parts[1].decode("latin-1") if len(parts) > 2 else "?",
                                              mask(parts[-1].decode("latin-1"), show_secrets),
                                              'smtp.req.command == "AUTH"'))
                            except (ValueError, IndexError):
                                pass
                        else:
                            smtp_state[key] = ["SMTP AUTH LOGIN", None, None, i,
                                               [m.group(2)] if m.group(2) else []]
                    elif st and st[0] == "SMTP AUTH LOGIN" and re.match(r"^[A-Za-z0-9+/=]+$", s):
                        st[4].append(s)
                        if len(st[4]) >= 2:
                            try:
                                u = base64.b64decode(st[4][0]).decode("latin-1")
                                pw = base64.b64decode(st[4][1]).decode("latin-1")
                                creds.append(("SMTP AUTH LOGIN", st[3], p.src, p.dst, u,
                                              mask(pw, show_secrets),
                                              'smtp.req.command == "AUTH"'))
                            except ValueError:
                                pass
                            del smtp_state[key]
            continue
        if p.proto == "UDP" and {p.sport, p.dport} & {161, 162}:
            r = parse_snmp_community(pl)
            if r:
                snmp.append((i, p.src, p.dst, r[0], r[1]))

    if packets == 0:
        raise CaptureError("capture contains no packets")

    t0 = t_first or 0.0
    duration = (t_last - t_first) if t_first is not None and t_last is not None else 0.0

    # ---- finalize FTP/POP3 credentials --------------------------------------
    for key, st in smtp_state.items():
        if st[0] in ("FTP", "POP3") and st[2] is not None:
            fl = flows[key]
            creds.append((f"{st[0]} login", st[3], fl.client, fl.server, st[1],
                          mask(st[2], show_secrets),
                          f'{st[0].lower()}.request.command == "PASS"'))

    # ---- telnet sessions -----------------------------------------------------
    for fl in flows.values():
        if fl.proto == "TCP" and fl.sport == 23 and fl.pkts > 3:
            raw = re.sub(rb"\xff\xfa.*?\xff\xf0|\xff[\xfb-\xfe].|\xff.", b"",
                         bytes(fl.client_data), flags=re.S)  # strip Telnet negotiation
            typed = bytes(b for b in raw if 32 <= b < 127 or b in (13, 10))
            sample = typed.decode("latin-1").replace("\r", "⏎").replace("\n", "")[:60]
            creds.append(("Telnet session", fl.first_no, fl.client, fl.server,
                          "(keystrokes in cleartext)",
                          sample if show_secrets else f"{len(typed)} typed characters visible",
                          f"telnet && ip.addr == {fl.server}"))

    # ---- findings: credentials ---------------------------------------------
    for kind, no, src, dst, user, pw, wf in creds:
        sev = "medium" if kind == "Telnet session" else "high"
        findings.append(Finding(
            "PCAP-001", sev, f"Cleartext credentials: {kind}",
            "Anyone who can capture this traffic (shared Wi-Fi, a compromised switch, an ISP) "
            "can read this login. Move the service to an encrypted protocol (SFTP/FTPS, SSH, "
            "IMAPS/POP3S, SMTP with STARTTLS, HTTPS) and change the password.",
            [f"packet #{no}: {src} → {dst} · user: {user} · secret: {pw}"], wf))
    by_comm = defaultdict(list)
    for no, src, dst, ver, comm in snmp:
        by_comm[(ver, comm)].append((no, src, dst))
    for (ver, comm), items in by_comm.items():
        weak = comm.lower() in ("public", "private", "cisco", "community", "snmp", "admin")
        findings.append(Finding(
            "PCAP-002", "high" if weak else "medium",
            f"SNMP{ver} community string sent in cleartext" + (" (default value)" if weak else ""),
            "SNMP v1/v2c communities work like passwords and travel unencrypted. Use SNMPv3 "
            "with authPriv, or at least a non-default community restricted by an ACL.",
            [f"{len(items)} packet(s), first #{items[0][0]}: {items[0][1]} → {items[0][2]} "
             f"· community: {mask(comm, show_secrets)}"], "snmp.community"))

    # ---- cleartext services in use ---------------------------------------
    svc_seen = defaultdict(list)
    for fl in flows.values():
        if fl.sport in CLEARTEXT_SERVICES and fl.pkts > 2:
            svc_seen[CLEARTEXT_SERVICES[fl.sport]].append(fl)
    cred_kinds = {c[0].split()[0] for c in creds} | ({"SNMP"} if snmp else set())
    for name, fls in svc_seen.items():
        if name in cred_kinds:
            continue
        findings.append(Finding(
            "PCAP-003", "low", f"Unencrypted protocol in use: {name}",
            "This protocol sends data without encryption. Prefer its secure version.",
            [f"{len(fls)} session(s), e.g. {fls[0].client} → {fls[0].server}:{fls[0].sport}"],
            f"tcp.port == {fls[0].sport} || udp.port == {fls[0].sport}"))

    # ---- scans ---------------------------------------------------------------
    for src, targets in syn_targets.items():
        for dst, ports in targets.items():
            failed = [pt for pt in ports if (src, dst, pt) not in answered]
            if len(ports) >= 15 and len(failed) >= 0.5 * len(ports):
                found_open = sorted(pt for pt in ports if (src, dst, pt) in answered)
                findings.append(Finding(
                    "PCAP-010", "high", f"Port scan: {src} probed {len(ports)} ports on {dst}",
                    "Many TCP SYNs to different ports from one host is the signature of a port "
                    "scan (e.g. nmap -sS). If this was not an authorised test, treat the source "
                    "as hostile and check what it did next.",
                    [f"first SYN at packet #{syn_first[src]}",
                     f"ports that answered SYN/ACK (open): "
                     f"{', '.join(map(str, found_open[:20])) or 'none'}"],
                    f"ip.src == {src} && tcp.flags.syn == 1 && tcp.flags.ack == 0"))
        for port, hosts in syn_ports_hosts[src].items():
            failed = [h for h in hosts if (src, h, port) not in answered]
            if len(hosts) >= 15 and len(failed) >= 0.6 * len(hosts):
                findings.append(Finding(
                    "PCAP-011", "medium",
                    f"Host sweep: {src} probed port {port} on {len(hosts)} hosts",
                    "Scanning one service across many hosts (e.g. SMB/445, RDP/3389) is typical "
                    "of worms and attackers looking for a foothold.",
                    [f"sample targets: {', '.join(sorted(hosts)[:5])}"],
                    f"ip.src == {src} && tcp.dstport == {port} && tcp.flags.syn == 1"))
    for src, hosts in ping_targets.items():
        if len(hosts) >= 10:
            findings.append(Finding(
                "PCAP-012", "low", f"Ping sweep: {src} pinged {len(hosts)} hosts",
                "Host discovery. Often the first step of a scan.",
                [f"sample targets: {', '.join(sorted(hosts)[:5])}"],
                f"ip.src == {src} && (icmp.type == 8 || icmpv6.type == 128)"))

    # ---- ARP spoofing --------------------------------------------------------
    mac_ips = defaultdict(set)
    for ip, macs in arp_claims.items():
        for m in macs:
            mac_ips[m].add(ip)
        if len(macs) > 1:
            ev = [f"{m} claimed {ip} in {len(nos)} packet(s), first #{nos[0]}"
                  for m, nos in macs.items()]
            findings.append(Finding(
                "PCAP-020", "critical", f"ARP spoofing: {ip} claimed by {len(macs)} MAC addresses",
                "Two devices answering for the same IP is the classic sign of ARP poisoning: "
                "an attacker positions itself between victims and the gateway (man-in-the-"
                "middle) to read or alter their traffic. Enable Dynamic ARP Inspection on the "
                "switch and find the device with the extra MAC.",
                ev, f"arp.src.proto_ipv4 == {ip} || arp.duplicate-address-detected"))
    for m, ips in mac_ips.items():
        if len(ips) >= 3 and not any(len(arp_claims[ip]) > 1 for ip in ips):
            findings.append(Finding(
                "PCAP-021", "medium", f"One MAC ({m}) claims {len(ips)} IP addresses",
                "Can be a router with proxy ARP, or an ARP-poisoning tool. Verify this MAC "
                "belongs to a legitimate gateway.",
                [", ".join(sorted(ips)[:8])], f"arp.src.hw_mac == {m}"))

    # A MAC that speaks ARP for several IPs, while routed (Internet) traffic
    # switches from one MAC to another, is ARP poisoning of the gateway.
    big_routers = {m: nos for m, nos in routed_macs.items() if len(nos) >= 3}
    flagged_arp = {f.title for f in findings if f.id == "PCAP-020"}
    if len(big_routers) >= 2 and not flagged_arp:
        order = sorted(big_routers.items(), key=lambda kv: kv[1][0])
        (old, old_nos), (new, new_nos) = order[0], order[-1]
        suspects = [m for m in big_routers if len(arp_sender_ips.get(m, set())) >= 2]
        ev = [f"Internet traffic first arrived from {old} (packet #{old_nos[0]}), later from "
              f"{new} (packet #{new_nos[0]})"]
        for m in suspects:
            ev.append(f"{m} sent ARP packets as {', '.join(sorted(arp_sender_ips[m]))}")
        findings.append(Finding(
            "PCAP-022", "critical" if suspects else "high",
            "Gateway MAC changed mid-capture" + (" (ARP poisoning)" if suspects else ""),
            "Traffic from the Internet should always arrive from the router's MAC. Here it "
            "switched to another device"
            + (" that also announces itself with several IP addresses via ARP. That is how "
               "ARP-poisoning tools (Ettercap, Cain, arpspoof) put themselves in the middle."
               if suspects else ". This can be a router failover, or ARP poisoning.")
            + " Enable Dynamic ARP Inspection and check the MAC table of the switch.",
            ev, f"eth.src == {new} && !(ip.src == 10.0.0.0/8 || ip.src == 172.16.0.0/12 || "
                f"ip.src == 192.168.0.0/16)"))

    # ---- DNS anomalies -------------------------------------------------------
    for base, names in dns_names_by_base.items():
        subs = [n[:-len(base)].rstrip(".") for n in names if n != base]
        subs = [s for s in subs if s]
        if len(subs) < 15:
            continue
        avg_len = statistics.mean(len(s) for s in subs)
        ent = statistics.mean(entropy(s.replace(".", "")) for s in subs)
        if avg_len >= 20 and ent >= 3.5:
            findings.append(Finding(
                "PCAP-030", "high", f"Possible DNS tunnelling via {base}",
                "Many unique, long, random-looking subdomains under one domain is how data is "
                "smuggled out (or commands smuggled in) through DNS, which firewalls rarely "
                "block. Check which host made these queries and block the domain.",
                [f"{len(subs)} unique subdomains · average length {avg_len:.0f} · entropy "
                 f"{ent:.1f} bits/char", f"example: {sorted(subs, key=len)[-1][:70]}.{base}"],
                f'dns.qry.name contains "{base}"'))
    for client, names in nxdomain.items():
        if len(names) >= 10:
            findings.append(Finding(
                "PCAP-031", "medium", f"{client} received {len(names)} NXDOMAIN answers",
                "Lots of failed lookups for different names can mean malware using a domain "
                "generation algorithm (DGA) to find its C2 server, or simply a "
                "misconfiguration.",
                ["sample: " + ", ".join(sorted(names)[:5])],
                f"dns.flags.rcode == 3 && ip.dst == {client}"))
    if dns_types.get("TXT", 0) >= 20:
        findings.append(Finding(
            "PCAP-032", "low", f"High volume of DNS TXT queries ({dns_types['TXT']})",
            "TXT records are commonly abused for DNS tunnelling and C2. Often benign (SPF, "
            "verification), so check the names.", [], "dns.qry.type == 16"))

    # ---- beaconing -----------------------------------------------------------
    starts = defaultdict(list)
    for fl in flows.values():
        if fl.proto == "TCP" and not fl.syn:
            continue
        if fl.sport in (53, 67, 68, 123, 137, 138, 1900, 5353, 5355):
            continue
        try:
            dst_ip = ipaddress.ip_address(fl.server)
            if dst_ip.is_multicast or fl.server.endswith(".255"):
                continue
        except ValueError:
            continue
        starts[(fl.client, fl.server, fl.sport)].append(fl.first)
    for (c, s, port), ts_list in starts.items():
        if len(ts_list) < 6:
            continue
        ts_list.sort()
        gaps = [b - a for a, b in zip(ts_list, ts_list[1:]) if b - a > 0.5]
        if len(gaps) < 4:
            continue
        med = statistics.median(gaps)
        regular = [g for g in gaps if abs(g - med) <= 0.2 * med]
        mean = statistics.mean(regular) if regular else med
        cv = statistics.pstdev(regular) / mean if len(regular) > 1 and mean else 1
        if len(regular) >= 4 and len(regular) >= 0.6 * len(gaps) and med >= 1:
            names = ", ".join(sorted(resolved.get(s, set()))[:2])
            findings.append(Finding(
                "PCAP-040", "high" if not is_private(s) else "medium",
                f"Beaconing: {c} → {s}:{port} every ~{mean:.1f}s",
                "Connections at a regular interval are typical of malware checking in with its "
                "command-and-control (C2) server. Legitimate software (updaters, monitoring) "
                "can do this too, so check what the destination is.",
                [f"{len(ts_list)} connections · interval {mean:.1f}s ± {cv * 100:.0f}%"
                 + (f" · destination name: {names}" if names else "")],
                f"ip.addr == {s} && tcp.flags.syn == 1 && tcp.flags.ack == 0"))

    # ---- executable downloads ----------------------------------------------
    for no, src, host, uri in exec_downloads[:15]:
        findings.append(Finding(
            "PCAP-050", "high", f"Executable/script downloaded over plain HTTP: {uri[:60]}",
            "Malware droppers and exploit kits often fetch payloads over unencrypted HTTP. "
            "Check whether the file was expected, and hash it (File → Export Objects → HTTP).",
            [f"packet #{no}: {src} → {host}{uri[:100]}"],
            f'http.request.uri contains "{uri.split("?")[0].rsplit("/", 1)[-1][:40]}"'))
    if mz_seen and not exec_downloads:
        no, src, dst = mz_seen[0]
        findings.append(Finding(
            "PCAP-051", "high", "Windows executable (MZ header) in an HTTP response",
            "A .exe/.dll was delivered over HTTP, possibly disguised with another file name.",
            [f"packet #{no}: {src} → {dst} ({len(mz_seen)} response(s))"],
            'http.response && data-text-lines contains "MZ" || http.content_type contains "octet"'))

    # ---- remote shells / exploit payloads -------------------------------------
    for (key, kind), (no, sample) in shells.items():
        if kind == "shellcode":
            findings.append(Finding(
                "PCAP-070", "critical", "Exploit shellcode on the wire (Metasploit stub)",
                "The bytes match the x86 shellcode stub used by Metasploit payloads: something "
                "was exploited or a payload was staged. Treat the receiving host as compromised.",
                [f"packet #{no}: {sample}"], f"frame contains fc:e8 && tcp.port == {key[1][1]}"))
        else:
            findings.append(Finding(
                "PCAP-071", "critical", "Command shell over the network",
                "A Windows/Unix command prompt is being sent over a plain TCP connection. On "
                "an unusual port this is almost always a reverse or bind shell from an attacker.",
                [f"packet #{no}: {sample}"],
                f'tcp.port == {key[1][1]} && tcp.port == {key[2][1]}'))
    by_ct = defaultdict(list)
    for no, server, client, ct in risky_responses:
        by_ct[ct].append((no, server, client))
    for ct, items in by_ct.items():
        flash = "flash" in ct
        findings.append(Finding(
            "PCAP-052", "medium" if flash else "high",
            f"{RISKY_CT[ct]} delivered over HTTP ({len(items)}×)",
            "Content types like this are how exploit kits and droppers deliver their payload. "
            "Export it (File → Export Objects → HTTP), hash it and check it on VirusTotal."
            + (" Flash ads were normal before 2020, so in an old capture this may be harmless; "
               "Flash in recent traffic is a strong red flag." if flash else ""),
            [f"packet #{no}: {server} → {client}" for no, server, client in items[:3]],
            f'http.content_type == "{ct}"'))
    by_hostset = defaultdict(list)
    for token, hosts in query_tokens.items():
        if len({base_domain(h) for h in hosts}) >= 2:
            by_hostset[tuple(sorted(hosts))].append(token)
    for hosts, tokens in by_hostset.items():
        findings.append(Finding(
            "PCAP-041", "high", f"Same random ID posted to {len(hosts)} unrelated sites",
            "Malware identifies the infected machine with a random ID and POSTs it to several "
            "C2 servers (often hacked websites). Browsers don't do this.",
            [f"{', '.join(tokens[:3])} → {', '.join(hosts)}"],
            f'http.request.method == "POST" && http.request.uri contains "{tokens[0]}"'))
    for (host, script), queries in php_posts.items():
        rnd = [q for q in queries if entropy(q) >= 3.2 and len(q) >= 10]
        if len(queries) >= 3 and len(set(queries)) == len(queries) and len(rnd) >= 3:
            findings.append(Finding(
                "PCAP-042", "medium", f"C2-style check-ins: POSTs to {host}{script}",
                "Repeated POSTs to the same PHP script, each with a different random query "
                "string, is a common malware check-in pattern (CryptoWall, many loaders).",
                [f"{len(queries)} POSTs, e.g. ?{queries[0][:40]}"],
                f'http.host == "{host}" && http.request.method == "POST"'))
    for host, n in http_hosts.items():
        labels = host.split(".")
        if len(labels) < 2 or re.fullmatch(r"[\d.]+", host):
            continue
        tld, first = labels[-1], labels[0]
        vowels = sum(c in "aeiou" for c in first)
        randomish = len(first) >= 5 and first.isalpha() and vowels / len(first) < 0.15
        if tld in ABUSED_TLDS and (randomish or len(labels) >= 3):
            findings.append(Finding(
                "PCAP-043", "medium" if randomish else "low",
                f"Suspicious domain: {host}",
                "Random-looking names on cheap, frequently abused TLDs are typical of exploit "
                "kits, phishing and malware infrastructure.",
                [f"{n} HTTP request(s)"], f'http.host == "{host}"'))

    # ---- large uploads -------------------------------------------------------
    for fl in sorted(flows.values(), key=lambda f: -f.c2s)[:5]:
        if fl.c2s >= upload_mb * 1_000_000 and is_private(fl.client) and not is_private(fl.server):
            findings.append(Finding(
                "PCAP-060", "medium",
                f"Large upload: {fl.client} sent {fl.c2s / 1e6:.1f} MB to {fl.server}:{fl.sport}",
                "Big outbound transfers to the Internet can be backups or cloud sync, but also "
                "data exfiltration. Confirm it was expected.",
                [f"{fl.pkts} packets · from {_fmt_ts(fl.first, t0)} to {_fmt_ts(fl.last, t0)}"],
                f"ip.addr == {fl.server} && tcp.port == {fl.sport}"))

    findings.sort(key=lambda f: (SEV_RANK[f.severity], f.id))

    # ---- summary -------------------------------------------------------------
    conv = sorted(flows.values(), key=lambda f: -(f.c2s + f.s2c + f.pkts))[:top]
    externals = sorted({ip for ip in list(talkers_tx) + list(talkers_rx) if not is_private(ip)})
    return {
        "file": path,
        "packets": packets,
        "bytes": total_bytes,
        "start": t_first,
        "duration_s": round(duration, 3),
        "link_types": {str(k): v for k, v in links.items()},
        "layer3": dict(l3.most_common()),
        "layer4": dict(l4.most_common()),
        "applications": dict(apps.most_common(top)),
        "top_talkers": [(ip, talkers_tx[ip], talkers_rx[ip]) for ip, _ in
                        (talkers_tx + talkers_rx).most_common(top)],
        "conversations": [{"proto": f.proto, "client": f"{f.client}:{f.cport}",
                           "server": f"{f.server}:{f.sport}",
                           "service": PORT_NAMES.get(f.sport, ""), "packets": f.pkts,
                           "bytes_c2s": f.c2s, "bytes_s2c": f.s2c,
                           "duration_s": round(f.last - f.first, 3)} for f in conv],
        "dns_queries": dns_queries.most_common(top * 2),
        "tls_sni": sni.most_common(top * 2),
        "http_requests": [{"packet": n, "client": c, "host": h, "method": m, "uri": u}
                          for n, c, h, m, u in http_reqs[:top * 2]],
        "user_agents": ua.most_common(5),
        "arp": dict(arp_ops),
        "external_ips": externals[:50],
        "findings": [asdict(f) for f in findings],
    }


# --------------------------------------------------------------------------- #
# Output
# --------------------------------------------------------------------------- #

def human_bytes(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def render_md(r: dict) -> str:
    sev = Counter(f["severity"] for f in r["findings"])
    out = [f"# Packet capture analysis: `{Path(r['file']).name}`", "",
           f"**{r['packets']:,} packets · {human_bytes(r['bytes'])} · "
           f"{r['duration_s']:.1f} s**"
           + (" · " + " · ".join(f"{SEV_ICON[s]} {sev[s]} {s}" for s in SEVERITIES if sev[s])
              if r["findings"] else " · no findings"), ""]
    if r["findings"]:
        out += ["## Findings", ""]
        for i, f in enumerate(r["findings"], 1):
            out += [f"### {i}. {SEV_ICON[f['severity']]} {f['title']}",
                    f"`{f['id']}` · {f['severity']}", "", f["detail"], ""]
            if f["evidence"]:
                out += ["```"] + f["evidence"] + ["```"]
            if f["wireshark"]:
                out += [f"Verify in Wireshark: `{f['wireshark']}`"]
            out.append("")
    out += ["## Traffic overview", "",
            "| Layer | Breakdown |", "|---|---|",
            "| Network | " + ", ".join(f"{k} {v}" for k, v in r["layer3"].items()) + " |",
            "| Transport | " + ", ".join(f"{k} {v}" for k, v in r["layer4"].items()) + " |",
            "| Services | " + ", ".join(f"{k} {v}" for k, v in r["applications"].items()) + " |",
            ""]
    if r["top_talkers"]:
        out += ["### Top talkers", "", "| Host | Sent | Received |", "|---|---|---|"]
        out += [f"| {ip} | {human_bytes(tx)} | {human_bytes(rx)} |" for ip, tx, rx in r["top_talkers"]]
        out.append("")
    if r["conversations"]:
        out += ["### Top conversations", "",
                "| Client | Server | Service | Packets | Up | Down | Duration |",
                "|---|---|---|---|---|---|---|"]
        out += [f"| {c['client']} | {c['server']} | {c['service'] or c['proto']} | {c['packets']} | "
                f"{human_bytes(c['bytes_c2s'])} | {human_bytes(c['bytes_s2c'])} | "
                f"{c['duration_s']:.1f}s |" for c in r["conversations"]]
        out.append("")
    if r["dns_queries"]:
        out += ["### DNS lookups", "", ", ".join(f"`{n}` ×{c}" for n, c in r["dns_queries"]), ""]
    if r["tls_sni"]:
        out += ["### HTTPS sites (TLS SNI)", "", ", ".join(f"`{n}` ×{c}" for n, c in r["tls_sni"]), ""]
    if r["http_requests"]:
        out += ["### HTTP requests", "", "| # | Client | Request |", "|---|---|---|"]
        out += [f"| {h['packet']} | {h['client']} | {h['method']} {h['host']}{h['uri'][:70]} |"
                for h in r["http_requests"]]
        out.append("")
    if r["arp"]:
        out += [f"ARP: " + ", ".join(f"{k} {v}" for k, v in r["arp"].items()), ""]
    unknown = [k for k in r["link_types"] if k not in ("0", "1", "12", "14", "101", "108",
                                                          "113", "228", "229", "276")]
    if unknown:
        out += [f"⚠️ Link type(s) {', '.join(unknown)} (e.g. raw 802.11/radiotap) are counted but "
                "not decoded. Decrypted/converted Ethernet captures give full results.", ""]
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Security analysis of a pcap/pcapng file")
    ap.add_argument("capture")
    ap.add_argument("--format", choices=["md", "json"], default="md")
    ap.add_argument("--show-secrets", action="store_true",
                    help="print captured passwords in full (default: masked)")
    ap.add_argument("--top", type=int, default=10, help="rows in summary tables")
    ap.add_argument("--fail-on", choices=SEVERITIES[:-1])
    ap.add_argument("--upload-mb", type=float, default=5.0,
                    help="flag private→Internet uploads larger than this (default 5 MB)")
    a = ap.parse_args(argv)
    try:
        r = analyze(a.capture, a.show_secrets, a.top, a.upload_mb)
    except (CaptureError, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    print(json.dumps(r, indent=2, default=str) if a.format == "json" else render_md(r))
    if a.fail_on and any(SEV_RANK[f["severity"]] <= SEV_RANK[a.fail_on] for f in r["findings"]):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
