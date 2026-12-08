#!/usr/bin/env python3
"""lab_validator: cross-device sanity checks for multi-device Cisco labs.

Point it at the configs for every device in a lab (one file per device, or a
single file/markdown document containing several devices, split on
``hostname``). It finds the mistakes that make a Packet Tracer / GNS3 lab "not
work" for no obvious reason:

  * duplicate IPs, network/broadcast addresses used as host IPs
  * mismatched masks or OSPF areas / EIGRP AS on the two ends of a link
  * OSPF on a passive interface facing a neighbour (no adjacency)
  * interfaces not covered by any OSPF network statement, and statements that
    match nothing
  * static-route next hops that are not on a connected subnet
  * DHCP pools whose default-router is wrong, or remote pools with no
    ``ip helper-address`` on the gateway interface
  * router-on-a-stick sub-interfaces for VLANs no switch carries; access VLANs
    not allowed on any trunk
  * switch ``ip default-gateway`` outside the management subnet
  * router interfaces left shut down

Usage
  python lab_validator.py R1.txt R2.txt SW1.txt
  python lab_validator.py lab-configs/            # every *.txt/*.cfg/*.ios/*.md
  python lab_validator.py lab.md --format json

Exit code 1 if any ERROR was found, 0 otherwise. No third-party packages.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ios_parser as iosp  # noqa: E402

PHYSICAL = re.compile(r"^(gigabitethernet|gi|g|fastethernet|fa|f|ethernet|eth|e|serial|se|s|"
                      r"tengigabitethernet|te)\d", re.I)


@dataclass
class Iface:
    name: str
    line: int
    ips: list[ipaddress.IPv4Interface] = field(default_factory=list)
    shutdown: bool = False
    no_shutdown: bool = False
    switchport: bool = False
    mode: str | None = None
    access_vlan: int | None = None
    trunk_allowed: set[int] | None = None  # None = all
    native_vlan: int = 1
    dot1q: int | None = None
    helpers: list[ipaddress.IPv4Address] = field(default_factory=list)
    ospf_area: str | None = None
    dhcp_client: bool = False

    @property
    def is_sub(self) -> bool:
        return "." in self.name

    @property
    def is_svi(self) -> bool:
        return self.name.lower().startswith("vlan")


@dataclass
class Device:
    name: str
    source: str
    ifaces: list[Iface] = field(default_factory=list)
    vlans: set[int] = field(default_factory=set)
    dhcp_pools: list[dict] = field(default_factory=list)
    excluded: list[tuple[ipaddress.IPv4Address, ipaddress.IPv4Address]] = field(default_factory=list)
    ospf: list[dict] = field(default_factory=list)       # {pid, net, area, line}
    ospf_passive: dict[str, set[str]] = field(default_factory=dict)  # pid -> iface names
    ospf_passive_default: set[str] = field(default_factory=set)
    ospf_no_passive: dict[str, set[str]] = field(default_factory=dict)
    eigrp: list[dict] = field(default_factory=list)      # {asn, net, line}
    routes: list[dict] = field(default_factory=list)     # {prefix, nexthop, iface, line}
    default_gateway: tuple[ipaddress.IPv4Address, int] | None = None
    is_script: bool = False

    @property
    def is_switch(self) -> bool:
        return any(i.switchport for i in self.ifaces)

    def connected(self) -> list[tuple[Iface, ipaddress.IPv4Interface]]:
        return [(i, ip) for i in self.ifaces if not i.shutdown for ip in i.ips]


@dataclass
class Issue:
    level: str  # ERROR | WARN | INFO
    id: str
    device: str
    message: str
    hint: str = ""


# --------------------------------------------------------------------------- #
# Parsing
# --------------------------------------------------------------------------- #

def _vlan_list(spec: str) -> set[int]:
    out: set[int] = set()
    for part in spec.replace(" ", "").split(","):
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            if a.isdigit() and b.isdigit():
                out.update(range(int(a), int(b) + 1))
        elif part.isdigit():
            out.add(int(part))
    return out


def _mask_net(addr: str, mask: str) -> ipaddress.IPv4Interface | None:
    try:
        return ipaddress.IPv4Interface(f"{addr}/{mask}")
    except ValueError:
        return None


def _wild_net(addr: str, wild: str) -> ipaddress.IPv4Network | None:
    try:
        w = int(ipaddress.IPv4Address(wild))
        if (w + 1) & w:
            return None
        return ipaddress.IPv4Network(f"{addr}/{32 - bin(w).count('1')}", strict=False)
    except ValueError:
        return None


def _area(a: str) -> str:
    return str(ipaddress.IPv4Address(int(a))) if a.isdigit() else a


def parse_device(text: str, source: str) -> Device:
    blocks = iosp.parse(text)
    d = Device(iosp.hostname(blocks, Path(source).stem), source)
    d.is_script = bool(re.search(r"^\s*(conf(igure)?\s+t|no shutdown)", text, re.M | re.I))

    for b in blocks:
        t = b.text
        if t.startswith("interface ") and not t.startswith("interface range"):
            ifc = Iface(t.split(None, 1)[1].replace(" ", ""), b.header.no)
            for c in b.child_lines():
                m = re.match(r"^ip address (\S+) (\S+)( secondary)?$", c)
                if m:
                    ip = _mask_net(m.group(1), m.group(2))
                    if ip:
                        ifc.ips.append(ip)
                elif c == "ip address dhcp":
                    ifc.dhcp_client = True
                elif c == "shutdown":
                    ifc.shutdown = True
                elif c == "no shutdown":
                    ifc.no_shutdown = True
                elif c.startswith("switchport"):
                    ifc.switchport = True
                    if c.startswith("switchport mode "):
                        ifc.mode = c.split()[2]
                    elif m := re.match(r"^switchport access vlan (\d+)", c):
                        ifc.access_vlan = int(m.group(1))
                    elif m := re.match(r"^switchport trunk native vlan (\d+)", c):
                        ifc.native_vlan = int(m.group(1))
                    elif m := re.match(r"^switchport trunk allowed vlan (.*)$", c):
                        spec = m.group(1).strip()
                        if spec == "all":
                            ifc.trunk_allowed = None
                        elif spec == "none":
                            ifc.trunk_allowed = set()
                        elif spec.startswith("add "):
                            ifc.trunk_allowed = (ifc.trunk_allowed or set()) | _vlan_list(spec[4:])
                        elif spec.startswith("remove "):
                            base = ifc.trunk_allowed if ifc.trunk_allowed is not None \
                                else set(range(1, 4095))
                            ifc.trunk_allowed = base - _vlan_list(spec[7:])
                        elif spec.startswith("except "):
                            ifc.trunk_allowed = set(range(1, 4095)) - _vlan_list(spec[7:])
                        else:
                            ifc.trunk_allowed = _vlan_list(spec)
                elif m := re.match(r"^encapsulation dot1q (\d+)", c, re.I):
                    ifc.dot1q = int(m.group(1))
                elif m := re.match(r"^ip helper-address (\S+)", c):
                    try:
                        ifc.helpers.append(ipaddress.IPv4Address(m.group(1)))
                    except ValueError:
                        pass
                elif m := re.match(r"^ip ospf \d+ area (\S+)", c):
                    ifc.ospf_area = _area(m.group(1))
            if ifc.access_vlan is None and ifc.switchport and ifc.mode != "trunk":
                ifc.access_vlan = 1
            d.ifaces.append(ifc)
        elif t.startswith("interface range "):
            vlan = None
            for c in b.child_lines():
                if m := re.match(r"^switchport access vlan (\d+)", c):
                    vlan = int(m.group(1))
            ifc = Iface(t.split(None, 1)[1], b.header.no, switchport=True,
                        mode="access", access_vlan=vlan or 1)
            ifc.shutdown = "shutdown" in b.child_lines()
            d.ifaces.append(ifc)
        elif m := re.match(r"^vlan ([\d,\- ]+)$", t):
            d.vlans |= _vlan_list(m.group(1))
        elif m := re.match(r"^ip dhcp pool (\S+)", t):
            pool = {"name": m.group(1), "line": b.header.no, "network": None, "router": None}
            for c in b.child_lines():
                if m2 := re.match(r"^network (\S+) (\S+)$", c):
                    try:
                        pool["network"] = ipaddress.IPv4Network(
                            f"{m2.group(1)}/{m2.group(2).lstrip('/')}", strict=False)
                    except ValueError:
                        pass
                elif m2 := re.match(r"^network (\S+/\d+)$", c):
                    pool["network"] = ipaddress.IPv4Network(m2.group(1), strict=False)
                elif m2 := re.match(r"^default-router (\S+)", c):
                    pool["router"] = ipaddress.IPv4Address(m2.group(1))
            d.dhcp_pools.append(pool)
        elif m := re.match(r"^ip dhcp excluded-address (\S+)( (\S+))?$", t):
            lo = ipaddress.IPv4Address(m.group(1))
            hi = ipaddress.IPv4Address(m.group(3)) if m.group(3) else lo
            d.excluded.append((lo, hi))
        elif m := re.match(r"^router ospf (\d+)", t):
            pid = m.group(1)
            for c in b.child_lines():
                if m2 := re.match(r"^network (\S+) (\S+) area (\S+)$", c):
                    net = _wild_net(m2.group(1), m2.group(2))
                    if net is not None:
                        d.ospf.append({"pid": pid, "net": net, "area": _area(m2.group(3)),
                                       "line": b.header.no})
                elif c == "passive-interface default":
                    d.ospf_passive_default.add(pid)
                elif m2 := re.match(r"^no passive-interface (.+)$", c):
                    d.ospf_no_passive.setdefault(pid, set()).add(m2.group(1).replace(" ", ""))
                elif m2 := re.match(r"^passive-interface (.+)$", c):
                    d.ospf_passive.setdefault(pid, set()).add(m2.group(1).replace(" ", ""))
        elif m := re.match(r"^router eigrp (\d+)", t):
            asn = m.group(1)
            for c in b.child_lines():
                if m2 := re.match(r"^network (\S+)( (\S+))?$", c):
                    if m2.group(3):
                        net = _wild_net(m2.group(1), m2.group(3))
                    else:  # classful
                        a = ipaddress.IPv4Address(m2.group(1))
                        first = int(str(a).split(".")[0])
                        p = 8 if first < 128 else 16 if first < 192 else 24
                        net = ipaddress.IPv4Network(f"{a}/{p}", strict=False)
                    if net is not None:
                        d.eigrp.append({"asn": asn, "net": net, "line": b.header.no})
        elif m := re.match(r"^ip route (\S+) (\S+) (\S+)( (\S+))?", t):
            try:
                prefix = ipaddress.IPv4Network(f"{m.group(1)}/{m.group(2)}", strict=False)
            except ValueError:
                continue
            nh, ifn = None, None
            for tok in (m.group(3), m.group(5)):
                if not tok:
                    continue
                if re.match(r"^\d+\.\d+\.\d+\.\d+$", tok):
                    nh = ipaddress.IPv4Address(tok)
                elif not tok.isdigit():
                    ifn = tok
            d.routes.append({"prefix": prefix, "nexthop": nh, "iface": ifn, "line": b.header.no})
        elif m := re.match(r"^ip default-gateway (\S+)", t):
            d.default_gateway = (ipaddress.IPv4Address(m.group(1)), b.header.no)
    return d


def _ospf_iface_area(d: Device, ifc: Iface, ip: ipaddress.IPv4Interface):
    if ifc.ospf_area:
        return ("iface", ifc.ospf_area)
    for o in d.ospf:
        if ip.ip in o["net"]:
            return (o["pid"], o["area"])
    return None


def _is_passive(d: Device, pid: str, ifname: str) -> bool:
    if pid in d.ospf_passive_default:
        return ifname not in d.ospf_no_passive.get(pid, set())
    return ifname in d.ospf_passive.get(pid, set())


# --------------------------------------------------------------------------- #
# Checks
# --------------------------------------------------------------------------- #

def validate(devices: list[Device]) -> list[Issue]:
    I: list[Issue] = []

    def add(level, id_, dev, msg, hint=""):
        I.append(Issue(level, id_, dev, msg, hint))

    names = [d.name for d in devices]
    for n in sorted({n for n in names if names.count(n) > 1}):
        add("WARN", "LAB-014", n, f"hostname '{n}' is used by {names.count(n)} devices",
            "Give every device a unique hostname so CDP/OSPF output is readable.")

    all_ips = [(d, i, ip) for d in devices for i, ip in d.connected()]
    owner = {}
    for d, i, ip in all_ips:
        key = ip.ip
        if key in owner:
            od, oi = owner[key]
            add("ERROR", "LAB-001", d.name,
                f"{ip.ip} on {i.name} is also used by {od.name} {oi.name}",
                "Every interface needs a unique IP. Re-check the addressing table.")
        else:
            owner[key] = (d, i)
        if ip.network.prefixlen < 31 and ip.ip in (ip.network.network_address,
                                                   ip.network.broadcast_address):
            what = "network" if ip.ip == ip.network.network_address else "broadcast"
            add("ERROR", "LAB-004", d.name,
                f"{i.name} uses {ip.ip}, which is the {what} address of {ip.network}",
                "Pick an address from the usable range.")

    for d in devices:
        conn = d.connected()
        for x in range(len(conn)):
            for y in range(x + 1, len(conn)):
                (i1, a), (i2, b) = conn[x], conn[y]
                if i1 is not i2 and a.network.overlaps(b.network):
                    add("ERROR", "LAB-002", d.name,
                        f"{i1.name} ({a.with_prefixlen}) and {i2.name} ({b.with_prefixlen}) "
                        f"are in overlapping subnets",
                        "A router cannot have two interfaces in the same subnet.")

    # links between devices
    links = []
    for x in range(len(all_ips)):
        for y in range(x + 1, len(all_ips)):
            d1, i1, a = all_ips[x]
            d2, i2, b = all_ips[y]
            if d1 is d2:
                continue
            if a.ip in b.network or b.ip in a.network:
                links.append((d1, i1, a, d2, i2, b))
                if a.network.prefixlen != b.network.prefixlen:
                    add("ERROR", "LAB-003", d1.name,
                        f"mask mismatch: {d1.name} {i1.name} {a.with_prefixlen} vs "
                        f"{d2.name} {i2.name} {b.with_prefixlen}",
                        "Both ends of a link must use the same subnet mask.")

    # OSPF / EIGRP across links
    for d1, i1, a, d2, i2, b in links:
        if not (d1.ospf or d2.ospf or i1.ospf_area or i2.ospf_area):
            pass
        else:
            o1, o2 = _ospf_iface_area(d1, i1, a), _ospf_iface_area(d2, i2, b)
            if o1 and o2 and o1[1] != o2[1]:
                add("ERROR", "LAB-010", d1.name,
                    f"OSPF area mismatch on link {d1.name} {i1.name} (area {o1[1]}) ↔ "
                    f"{d2.name} {i2.name} (area {o2[1]})",
                    "Both ends must be in the same area or the adjacency never forms.")
            for (d, i, o) in ((d1, i1, o1), (d2, i2, o2)):
                other = o2 if d is d1 else o1
                if o and other and o[0] != "iface" and _is_passive(d, o[0], i.name):
                    add("ERROR", "LAB-011", d.name,
                        f"{i.name} is passive in OSPF {o[0]} but faces OSPF neighbour "
                        f"{(d2 if d is d1 else d1).name}",
                        f"router ospf {o[0]}\n no passive-interface {i.name}")
            if bool(o1) != bool(o2) and (d1.ospf and d2.ospf):
                miss = (d1, i1) if not o1 else (d2, i2)
                add("WARN", "LAB-012", miss[0].name,
                    f"{miss[1].name} is not in OSPF, but the device on the other end runs OSPF "
                    f"on this link",
                    "Add a network statement covering this interface.")
        e1 = {e["asn"] for e in d1.eigrp if a.ip in e["net"]}
        e2 = {e["asn"] for e in d2.eigrp if b.ip in e["net"]}
        if e1 and e2 and not (e1 & e2):
            add("ERROR", "LAB-013", d1.name,
                f"EIGRP AS mismatch on link {d1.name} {i1.name} (AS {','.join(e1)}) ↔ "
                f"{d2.name} {i2.name} (AS {','.join(e2)})",
                "EIGRP neighbours must use the same autonomous-system number.")

    for d in devices:
        # OSPF statements that match nothing
        for o in d.ospf:
            if not any(ip.ip in o["net"] for _, ip in d.connected()):
                add("WARN", "LAB-015", d.name,
                    f"OSPF statement 'network {o['net'].network_address} "
                    f"{o['net'].hostmask} area {o['area']}' matches no interface",
                    "Check the wildcard mask (it is the inverse of the subnet mask).")
        if d.ospf:
            for i, ip in d.connected():
                if _ospf_iface_area(d, i, ip) is None and not i.is_svi and not d.is_switch:
                    add("INFO", "LAB-016", d.name,
                        f"{i.name} {ip.with_prefixlen} is not advertised in OSPF",
                        "Fine for an ISP/WAN link with a default route. Otherwise add a "
                        "network statement.")

        # static routes
        for r in d.routes:
            nh = r["nexthop"]
            if nh is None:
                continue
            on_link = [ip for _, ip in d.connected() if nh in ip.network]
            if not on_link:
                add("ERROR", "LAB-020", d.name,
                    f"static route to {r['prefix']} uses next hop {nh}, which is not on any "
                    f"connected subnet (line {r['line']})",
                    "The next hop must be the neighbour's IP on a directly connected link.")
            elif any(nh == ip.ip for _, ip in d.connected()):
                add("ERROR", "LAB-021", d.name,
                    f"static route to {r['prefix']} points to this router's own IP {nh}",
                    "Use the neighbour's IP, not your own.")

        # switch default gateway
        if d.default_gateway:
            gw, line = d.default_gateway
            svis = [ip for i, ip in d.connected() if i.is_svi]
            if svis and not any(gw in ip.network for ip in svis):
                add("ERROR", "LAB-030", d.name,
                    f"ip default-gateway {gw} is not in the management subnet "
                    f"({', '.join(ip.with_prefixlen for ip in svis)})",
                    "The gateway must be the router IP in the same subnet as the switch SVI.")
            elif not svis:
                add("WARN", "LAB-031", d.name,
                    "ip default-gateway is set but no management SVI has an IP address",
                    "interface vlan <MGMT>\n ip address <IP> <MASK>\n no shutdown")

        # router-on-a-stick: the parent of sub-interfaces must be up
        if not d.is_switch:
            by_name = {i.name.lower(): i for i in d.ifaces}
            parents = sorted({i.name.split(".")[0] for i in d.ifaces if i.is_sub and i.ips})
            for pn in parents:
                p = by_name.get(pn.lower())
                if p is None and d.is_script:
                    add("WARN", "LAB-042", d.name,
                        f"sub-interfaces of {pn} are configured but {pn} itself never gets "
                        f"'no shutdown'", f"interface {pn}\n no shutdown")
                elif p is not None and (p.shutdown or (d.is_script and not p.no_shutdown)):
                    add("ERROR" if p.shutdown else "WARN", "LAB-042", d.name,
                        f"{pn} carries sub-interfaces but is "
                        f"{'shut down' if p.shutdown else 'never brought up with no shutdown'}"
                        f"; every VLAN on it is down", f"interface {pn}\n no shutdown")

        # router physical interfaces left down
        if not d.is_switch:
            for i in d.ifaces:
                if not i.ips or i.is_sub or not PHYSICAL.match(i.name):
                    continue
                if i.shutdown:
                    add("WARN", "LAB-040", d.name, f"{i.name} has an IP but is shut down",
                        f"interface {i.name}\n no shutdown")
                elif d.is_script and not i.no_shutdown:
                    add("WARN", "LAB-041", d.name,
                        f"{i.name} has an IP but no 'no shutdown' (router ports start "
                        f"administratively down)", f"interface {i.name}\n no shutdown")

    # VLAN consistency
    switch_vlans: set[int] = set()
    for d in devices:
        if d.is_switch:
            switch_vlans |= d.vlans
            switch_vlans |= {i.access_vlan for i in d.ifaces if i.access_vlan}
    for d in devices:
        if d.is_switch:
            used = {i.access_vlan for i in d.ifaces if i.access_vlan and i.mode != "trunk"
                    and not i.shutdown}
            for v in sorted(used - d.vlans - {1}):
                add("INFO", "LAB-050", d.name,
                    f"VLAN {v} is used on access ports but not created with 'vlan {v}'",
                    f"IOS creates it automatically, but name it:\nvlan {v}\n name <NAME>")
            trunks = [i for i in d.ifaces if i.mode == "trunk" and not i.shutdown]
            if trunks:
                for v in sorted(used - {1}):
                    if not any(t.trunk_allowed is None or v in t.trunk_allowed for t in trunks):
                        add("ERROR", "LAB-051", d.name,
                            f"VLAN {v} has access ports but is not allowed on any trunk",
                            "Hosts in this VLAN cannot reach their gateway. Add it with "
                            "'switchport trunk allowed vlan add <VLAN>'.")
            for i in d.ifaces:
                if i.is_svi and i.ips:
                    v = int(re.sub(r"\D", "", i.name) or 0)
                    if v and v not in d.vlans and v not in used and v != 1:
                        add("WARN", "LAB-052", d.name,
                            f"{i.name} exists but VLAN {v} is not created or used on this switch",
                            f"vlan {v}  (the SVI stays down until the VLAN exists and has an "
                            f"active port)")
    if switch_vlans:
        for d in devices:
            for i in d.ifaces:
                if i.dot1q and i.dot1q not in switch_vlans and i.dot1q != 1:
                    add("WARN", "LAB-053", d.name,
                        f"{i.name} tags VLAN {i.dot1q}, but no switch in the lab has VLAN "
                        f"{i.dot1q}", "Create the VLAN on the switches and allow it on the trunk.")

    # DHCP
    iface_by_ip = {ip.ip: (d, i, ip) for d, i, ip in all_ips}
    for d in devices:
        for p in d.dhcp_pools:
            net, gw = p["network"], p["router"]
            if net is None:
                add("ERROR", "LAB-060", d.name, f"DHCP pool {p['name']} has no 'network' line")
                continue
            if gw is None:
                add("WARN", "LAB-061", d.name,
                    f"DHCP pool {p['name']} has no default-router; clients get no gateway",
                    f"ip dhcp pool {p['name']}\n default-router <GATEWAY-IP>")
            elif gw not in net:
                add("ERROR", "LAB-062", d.name,
                    f"DHCP pool {p['name']} default-router {gw} is outside the pool network {net}")
            elif gw not in iface_by_ip:
                add("ERROR", "LAB-063", d.name,
                    f"DHCP pool {p['name']} default-router {gw} is not configured on any "
                    f"device interface")
            if gw and not any(lo <= gw <= hi for lo, hi in d.excluded):
                add("WARN", "LAB-064", d.name,
                    f"gateway {gw} is not in an 'ip dhcp excluded-address' range",
                    f"ip dhcp excluded-address {gw}")
            local = any(ip.network == net for _, ip in d.connected())
            if not local:
                gws = [(dd, i) for dd, i, ip in all_ips if ip.network == net]
                if not gws:
                    add("WARN", "LAB-065", d.name,
                        f"DHCP pool {p['name']} ({net}) does not match any interface in the lab")
                else:
                    my_ips = {ip.ip for _, ip in d.connected()}
                    for dd, i in gws:
                        if not (set(i.helpers) & my_ips):
                            add("ERROR", "LAB-066", dd.name,
                                f"clients on {i.name} ({net}) need DHCP from {d.name}, but "
                                f"{i.name} has no 'ip helper-address' pointing to it",
                                f"interface {i.name}\n ip helper-address "
                                f"{sorted(my_ips)[0] if my_ips else '<DHCP-SERVER-IP>'}")
    return I


# --------------------------------------------------------------------------- #
# Input handling / output
# --------------------------------------------------------------------------- #

def split_devices(text: str, source: str) -> list[tuple[str, str]]:
    """Split a document holding several device configs on 'hostname' lines."""
    lines = [l for l in text.splitlines()
             if not l.strip().startswith("```") and not re.match(r"^#{1,6} ", l)]
    idx = [n for n, l in enumerate(lines)
           if re.match(r"^\s*(\S+\(config\)#\s*)?hostname \S+", l)]
    if len(idx) <= 1:
        return [("\n".join(lines), source)]
    chunks = []
    bounds = [0] + idx[1:] + [len(lines)]
    for k in range(len(bounds) - 1):
        chunks.append(("\n".join(lines[bounds[k]:bounds[k + 1]]), f"{source}#{k + 1}"))
    return chunks


def load(paths: list[str]) -> list[Device]:
    files: list[Path] = []
    for p in paths:
        pp = Path(p)
        if pp.is_dir():
            files += sorted(f for f in pp.iterdir()
                            if f.suffix.lower() in (".txt", ".cfg", ".ios", ".conf", ".md"))
        else:
            files.append(pp)
    devices = []
    for f in files:
        text = f.read_text(errors="replace")
        if not iosp.looks_like_ios(text) and not re.search(r"^\s*hostname \S+", text, re.M):
            continue  # e.g. a LAB.md handout sitting next to the configs
        for chunk, src in split_devices(text, str(f)):
            if chunk.strip() and re.search(r"^\s*(hostname|interface) ", chunk, re.M):
                devices.append(parse_device(chunk, src))
    return devices


def addressing_table(devices: list[Device]) -> str:
    rows = ["| Device | Interface | IP address | Mask | VLAN |", "|---|---|---|---|---|"]
    for d in devices:
        for i in d.ifaces:
            for ip in i.ips:
                vlan = i.dot1q or (int(re.sub(r"\D", "", i.name)) if i.is_svi else "")
                rows.append(f"| {d.name} | {i.name} | {ip.ip} | {ip.netmask} | {vlan} |")
            if i.dhcp_client:
                rows.append(f"| {d.name} | {i.name} | DHCP | — | |")
    return "\n".join(rows)


def render_md(devices: list[Device], issues: list[Issue]) -> str:
    e = sum(1 for i in issues if i.level == "ERROR")
    w = sum(1 for i in issues if i.level == "WARN")
    n = sum(1 for i in issues if i.level == "INFO")
    status = "✅ PASS" if e == 0 else "❌ FAIL"
    out = [f"# Lab validation: {status}", "",
           f"{len(devices)} device(s): {', '.join(d.name for d in devices)} · "
           f"{e} error(s) · {w} warning(s) · {n} info", ""]
    icon = {"ERROR": "❌", "WARN": "⚠️", "INFO": "ℹ️"}
    for lvl in ("ERROR", "WARN", "INFO"):
        group = [i for i in issues if i.level == lvl]
        if not group:
            continue
        out += [f"## {icon[lvl]} {lvl}", ""]
        for i in group:
            out.append(f"- **{i.device}** `{i.id}`: {i.message}")
            if i.hint:
                out.append("  ```\n  " + i.hint.replace("\n", "\n  ") + "\n  ```")
        out.append("")
    out += ["## Addressing table (from configs)", "", addressing_table(devices), ""]
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Cross-device validator for Cisco lab configs")
    ap.add_argument("paths", nargs="+", help="config files or a directory")
    ap.add_argument("--format", choices=["md", "json"], default="md")
    a = ap.parse_args(argv)
    try:
        devices = load(a.paths)
    except OSError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    if not devices:
        print("error: no device configs found", file=sys.stderr)
        return 2
    issues = validate(devices)
    order = {"ERROR": 0, "WARN": 1, "INFO": 2}
    issues.sort(key=lambda i: (order[i.level], i.id, i.device))
    if a.format == "json":
        print(json.dumps({"devices": [d.name for d in devices],
                          "errors": sum(i.level == "ERROR" for i in issues),
                          "issues": [i.__dict__ for i in issues]}, indent=2))
    else:
        print(render_md(devices, issues))
    return 1 if any(i.level == "ERROR" for i in issues) else 0


if __name__ == "__main__":
    sys.exit(main())
