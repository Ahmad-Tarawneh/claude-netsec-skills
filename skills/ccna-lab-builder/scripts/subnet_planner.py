#!/usr/bin/env python3
"""subnet_planner: exact VLSM addressing plans for network labs.

Language models are bad at subnet arithmetic. This script does it exactly.

Usage
  python subnet_planner.py 192.168.1.0/24 Sales:50 IT:20 Guest:10 --links 2
  python subnet_planner.py 10.0.0.0/16 HQ:500 Branch:120 --links 3 --vlans 10 --json

Each segment is NAME:HOSTS (HOSTS = number of usable addresses needed,
including printers/servers but NOT the gateway; the planner adds 1 for it).
--links N  adds N point-to-point router links (/30, or /31 with --p2p31).
--vlans S  numbers LAN segments as VLANs S, S+step, ... (--vlan-step, default 10).
--gateway first|last  which usable address is the default gateway (default first).
--growth PCT  reserve extra room per LAN (e.g. 25 = plan for 25% more hosts).

Segments are allocated largest-first, so blocks stay aligned and nothing
overlaps. The script exits 1 with a clear message if the plan does not fit.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import math
import sys
from dataclasses import asdict, dataclass


@dataclass
class Subnet:
    name: str
    kind: str              # "lan" | "link"
    vlan: int | None
    hosts_needed: int
    hosts_available: int
    network: str
    prefix: int
    mask: str
    wildcard: str
    gateway: str | None
    first_usable: str
    last_usable: str
    broadcast: str
    dhcp_range: str | None


def prefix_for(hosts: int, p2p31: bool = False) -> int:
    """Smallest prefix whose usable host count is >= hosts."""
    if p2p31 and hosts == 2:
        return 31
    if hosts <= 0:
        raise ValueError("host count must be positive")
    bits = math.ceil(math.log2(hosts + 2))
    return 32 - bits


def plan(base: str, segments: list[tuple[str, int]], links: int = 0, p2p31: bool = False,
         vlan_start: int | None = None, vlan_step: int = 10, gateway: str = "first",
         growth: int = 0) -> list[Subnet]:
    net = ipaddress.IPv4Network(base, strict=False)
    reqs = []
    for i, (name, hosts) in enumerate(segments):
        need = math.ceil(hosts * (1 + growth / 100)) + 1  # +1 for the gateway
        reqs.append(("lan", name, hosts, prefix_for(need), i))
    for i in range(links):
        reqs.append(("link", f"Link-{i + 1}", 2, prefix_for(2, p2p31), len(segments) + i))

    # Largest blocks first keeps every block naturally aligned.
    reqs.sort(key=lambda r: (r[3], r[4]))
    cursor = int(net.network_address)
    end = int(net.broadcast_address)
    out: list[Subnet] = []
    vlan_of = {}
    if vlan_start is not None:
        for i, (name, _) in enumerate(segments):
            vlan_of[name] = vlan_start + i * vlan_step

    for kind, name, hosts, prefix, _ in reqs:
        size = 2 ** (32 - prefix)
        if cursor % size:
            cursor += size - cursor % size
        if cursor + size - 1 > end:
            used = cursor - int(net.network_address)
            raise ValueError(
                f"'{name}' needs a /{prefix} ({size} addresses) but {base} only has "
                f"{net.num_addresses - used} addresses left. Use a bigger base network "
                f"(e.g. /{max(net.prefixlen - 1, 0)}) or fewer hosts.")
        sn = ipaddress.IPv4Network((cursor, prefix))
        cursor += size
        if prefix == 31:
            first, last, bcast = sn[0], sn[1], None
            usable = 2
        else:
            first, last, bcast = sn[1], sn[-2], sn[-1]
            usable = sn.num_addresses - 2
        gw = None
        dhcp = None
        if kind == "lan":
            gw = first if gateway == "first" else last
            lo = sn[2] if gateway == "first" else sn[1]
            hi = last if gateway == "first" else sn[-3]
            dhcp = f"{lo} - {hi}"
        out.append(Subnet(
            name=name, kind=kind, vlan=vlan_of.get(name), hosts_needed=hosts,
            hosts_available=usable - (1 if kind == "lan" else 0),
            network=str(sn), prefix=prefix, mask=str(sn.netmask),
            wildcard=str(sn.hostmask), gateway=str(gw) if gw else None,
            first_usable=str(first), last_usable=str(last),
            broadcast=str(bcast) if bcast else "n/a (/31)", dhcp_range=dhcp))
    return out


def summary(base: str, subnets: list[Subnet]) -> str:
    net = ipaddress.IPv4Network(base, strict=False)
    used = sum(ipaddress.IPv4Network(s.network).num_addresses for s in subnets)
    return f"{used}/{net.num_addresses} addresses allocated ({used * 100 // net.num_addresses}%)"


def render_md(base: str, subnets: list[Subnet]) -> str:
    has_vlan = any(s.vlan is not None for s in subnets)
    head = ["Segment"] + (["VLAN"] if has_vlan else []) + [
        "Hosts (need/fit)", "Network", "Mask", "Wildcard", "Gateway", "Usable range", "Broadcast"]
    rows = ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
    for s in subnets:
        cells = [s.name] + ([str(s.vlan) if s.vlan is not None else "—"] if has_vlan else []) + [
            f"{s.hosts_needed}/{s.hosts_available}", s.network, s.mask, s.wildcard,
            s.gateway or "—", f"{s.first_usable} – {s.last_usable}", s.broadcast]
        rows.append("| " + " | ".join(cells) + " |")
    return f"### Addressing plan for {base}\n\n" + "\n".join(rows) + f"\n\n{summary(base, subnets)}\n"


def parse_segment(text: str) -> tuple[str, int]:
    if ":" not in text:
        raise argparse.ArgumentTypeError(f"segment '{text}' must be NAME:HOSTS")
    name, hosts = text.rsplit(":", 1)
    if not hosts.isdigit() or int(hosts) < 1:
        raise argparse.ArgumentTypeError(f"segment '{text}': HOSTS must be a positive integer")
    return name.strip(), int(hosts)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Exact VLSM subnet planner")
    ap.add_argument("base", help="base network, e.g. 192.168.1.0/24")
    ap.add_argument("segments", nargs="*", type=parse_segment, help="NAME:HOSTS")
    ap.add_argument("--links", type=int, default=0, help="number of point-to-point links")
    ap.add_argument("--p2p31", action="store_true", help="use /31 for links (RFC 3021)")
    ap.add_argument("--vlans", type=int, metavar="START", help="assign VLAN IDs from START")
    ap.add_argument("--vlan-step", type=int, default=10)
    ap.add_argument("--gateway", choices=["first", "last"], default="first")
    ap.add_argument("--growth", type=int, default=0, metavar="PCT")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    if not a.segments and not a.links:
        ap.error("give at least one NAME:HOSTS segment or --links N")
    try:
        result = plan(a.base, a.segments, a.links, a.p2p31, a.vlans, a.vlan_step,
                      a.gateway, a.growth)
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    if a.json:
        print(json.dumps({"base": a.base, "summary": summary(a.base, result),
                          "subnets": [asdict(s) for s in result]}, indent=2))
    else:
        print(render_md(a.base, result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
