"""Tiny, dependency-free parser for Cisco IOS / IOS-XE configuration text.

It understands both formats people actually paste:

* ``show running-config`` output (children are indented under their parent), and
* hand-written CLI scripts (``conf t`` / ``interface g0/0`` / ``exit``) where
  nothing is indented and context has to be inferred.

The result is a flat list of :class:`Block` objects. A block is one top-level
command plus, for "mode" commands such as ``interface`` or ``router ospf``,
the sub-commands that belong to it. Line numbers are kept so reports can cite
evidence.

This file is shared by the network-config-auditor and ccna-lab-builder skills.
Keep both copies identical (CI checks this).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

# Commands that open a configuration sub-mode.
MODE_PREFIXES = (
    "interface ",
    "router ",
    "line ",
    "ip dhcp pool ",
    "ip access-list ",
    "ipv6 access-list ",
    "class-map ",
    "policy-map ",
    "crypto isakmp policy ",
    "crypto map ",
    "crypto pki trustpoint ",
    "key chain ",
    "controller ",
    "archive",
    "monitor session ",
    "object-group ",
    "zone security ",
    "zone-pair ",
)

# In a non-indented script, a line starting with one of these always belongs to
# global configuration, even if we are currently "inside" an interface.
TOP_LEVEL_PREFIXES = MODE_PREFIXES + (
    "hostname ",
    "vlan ",
    "ip route ",
    "ip dhcp ",
    "ip default-gateway ",
    "ip domain",
    "ip name-server ",
    "ip ssh ",
    "ip http ",
    "ip routing",
    "ip cef",
    "ip source-route",
    "ip finger",
    "ip bootp ",
    "ip nat inside source ",
    "ip nat outside source ",
    "ip nat pool ",
    "ip scp ",
    "ip options ",
    "ip tcp ",
    "ip forward-protocol ",
    "ipv6 unicast-routing",
    "ipv6 route ",
    "access-list ",
    "enable ",
    "username ",
    "service ",
    "no service ",
    "no ip domain",
    "no ip http",
    "no ip source-route",
    "no ip finger",
    "no ip bootp",
    "no ip routing",
    "no cdp run",
    "no lldp run",
    "banner ",
    "crypto key ",
    "snmp-server ",
    "no snmp-server ",
    "ntp ",
    "aaa ",
    "security ",
    "login block-for",
    "login on-",
    "login quiet",
    "login delay",
    "cdp run",
    "lldp run",
    "vtp ",
    "clock ",
    "boot ",
    "errdisable ",
    "spanning-tree mode",
    "spanning-tree vlan",
    "spanning-tree portfast default",
    "spanning-tree portfast bpduguard default",
    "spanning-tree portfast edge default",
    "spanning-tree loopguard default",
    "spanning-tree extend",
    "logging host",
    "logging buffered",
    "logging trap",
    "logging console",
    "logging monitor",
    "logging source-interface",
    "logging on",
    "no logging",
    "license ",
    "version ",
)

# Exec-mode noise that appears in pasted scripts and should be ignored.
NOISE = re.compile(
    r"^(enable|en|conf(igure)?( t(erminal)?)?|end|exit|write( memory)?|wr|"
    r"copy run(ning-config)? start(up-config)?|building configuration\.*|"
    r"current configuration.*|reload)$",
    re.IGNORECASE,
)


@dataclass
class Line:
    no: int
    text: str


@dataclass
class Block:
    header: Line
    children: list[Line] = field(default_factory=list)

    @property
    def text(self) -> str:
        return self.header.text

    def child_lines(self) -> list[str]:
        return [c.text for c in self.children]

    def has_child(self, prefix: str) -> bool:
        return any(c.text.startswith(prefix) for c in self.children)

    def child(self, prefix: str) -> Line | None:
        for c in self.children:
            if c.text.startswith(prefix):
                return c
        return None

    def children_with(self, prefix: str) -> list[Line]:
        return [c for c in self.children if c.text.startswith(prefix)]


def _is_mode(text: str) -> bool:
    if text.startswith("vlan ") and re.match(r"^vlan [\d,\- ]+$", text):
        return True
    return text.startswith(MODE_PREFIXES)


def _is_top_level(text: str) -> bool:
    return text.startswith(TOP_LEVEL_PREFIXES)


def parse(text: str) -> list[Block]:
    """Parse IOS config text into a list of top-level blocks."""
    blocks: list[Block] = []
    current: Block | None = None
    banner_delim: str | None = None

    for no, raw in enumerate(text.splitlines(), start=1):
        if banner_delim is not None:
            if banner_delim in raw:
                banner_delim = None
            continue

        line = raw.rstrip()
        if not line.strip():
            continue
        indented = line[:1] in (" ", "\t")
        stripped = line.strip()
        if re.match(r"^[\w.\-]+(\([\w\-]+\))?#", stripped):
            stripped = stripped.split("#", 1)[1].strip()
            indented = False
            if not stripped:
                continue
        if stripped.startswith("do "):
            continue
        if stripped.startswith("!"):
            if not indented:
                current = None
            continue
        if NOISE.match(stripped):
            if stripped.lower() in ("exit", "end"):
                current = None
            continue

        if stripped.startswith("banner "):
            parts = stripped.split(None, 2)
            if len(parts) == 3:
                body = parts[2]
                delim = "^C" if body.startswith("^C") else body[0]
                rest = body[len(delim):]
                if delim not in rest:
                    banner_delim = delim
            blocks.append(Block(Line(no, stripped)))
            current = None
            continue

        if indented and current is not None:
            current.children.append(Line(no, stripped))
            continue

        if not indented and current is not None and not _is_top_level(stripped):
            # Non-indented script: still inside the current mode.
            current.children.append(Line(no, stripped))
            continue

        block = Block(Line(no, stripped))
        blocks.append(block)
        current = block if _is_mode(stripped) else None

    return blocks


def find(blocks: list[Block], prefix: str) -> list[Block]:
    return [b for b in blocks if b.text.startswith(prefix)]


def first(blocks: list[Block], prefix: str) -> Block | None:
    for b in blocks:
        if b.text.startswith(prefix):
            return b
    return None


def hostname(blocks: list[Block], default: str = "device") -> str:
    b = first(blocks, "hostname ")
    return b.text.split(None, 1)[1].strip() if b else default


def looks_like_ios(text: str) -> bool:
    text = re.sub(r"(?m)^\s*[\w.\-]+(\([\w\-]+\))?#\s*", "", text)  # strip CLI prompts
    markers = ("hostname ", "interface ", "line vty", "line con", "ip route ",
               "router ospf", "router eigrp", "switchport", "enable secret",
               "access-list ", "ip access-list", "service ")
    hits = sum(1 for m in markers if re.search(r"(^|\n)\s*" + re.escape(m), text))
    return hits >= 2
