# Platform notes: Packet Tracer, GNS3, CML, containerlab

## Cisco Packet Tracer (default target)
Recommended device models (all free in PT 8.x):

| Role | Model | Interface names | Notes |
|---|---|---|---|
| Router | **ISR 2911** | `GigabitEthernet0/0`–`0/2` | 3 Gig ports. Add HWIC-2T for serial links (power off first). |
| Router (newer) | ISR 4331 | `GigabitEthernet0/0/0`–`0/0/2` | Three-level interface names |
| L2 switch | **Catalyst 2960-24TT** | `FastEthernet0/1`–`0/24`, `GigabitEthernet0/1`–`0/2` | dot1q only (no `trunk encapsulation` command) |
| L3 switch | Catalyst 3650-24PS | `GigabitEthernet1/0/1`–`1/0/24`, `1/1/1`–`1/1/4` | **Ships without a power supply.** Drag one into the module slot or it stays off. Needs `ip routing`. |
| L3 switch (alt) | Catalyst 3560-24PS | `FastEthernet0/1`–`0/24`, `GigabitEthernet0/1`–`0/2` | Needs `switchport trunk encapsulation dot1q` before trunking |
| Server | Server-PT | `FastEthernet0` | Services tab: DHCP, DNS, HTTP, TFTP, AAA |
| PC | PC-PT | `FastEthernet0` | Desktop → IP Configuration / Command Prompt |
| Cloud/ISP | Use a router named ISP | | Simulates the Internet with a loopback such as 8.8.8.8/32 |

Cabling in PT:
- Copper Straight-Through: PC↔switch, switch↔router.
- Copper Cross-Over: switch↔switch, router↔router (Ethernet), PC↔router. PT also auto-crosses between modern Gig ports.
- Serial DCE/DTE: router↔router serial. The DCE end needs `clock rate 64000`.

Known PT limitations (avoid these in PT labs or note them):
- No `show run | section` on some images. Not all `show` filters work.
- Limited IPv6 and QoS features. No MPLS, no VRF-lite on most images.
- `debug` output is minimal. Use Simulation mode instead.
- Interface-level OSPF (`ip ospf 1 area 0`) is supported on recent PT versions but not on older ones. Prefer `network` statements.

Build steps to include in every PT lab:
1. Place devices and rename them to match the hostnames (click device → Config → Display Name).
2. Cable exactly as in the cabling table.
3. Paste each config into the device's CLI tab (paste one block at a time if PT drops lines).
4. Set PC IPs (static or DHCP).
5. Wait for links to turn green (or fast-forward time), then run the verification steps.
6. Save as `<lab-name>.pkt`.

## GNS3 / Cisco CML / EVE-NG
- IOSv router: `GigabitEthernet0/0`–`0/3`. IOSvL2 switch: `GigabitEthernet0/0`–`3/3`.
- IOSvL2 trunks need `switchport trunk encapsulation dot1q`.
- Use VPCS for hosts in GNS3: `ip 192.168.10.10/24 192.168.10.1`, or `ip dhcp`.
- Real images support every config in `config-templates.md`.

## containerlab (optional output)
If the user wants infrastructure-as-code, also produce a `topology.clab.yml`
using `kind: cisco_iol` or `kind: linux` nodes, with the same link list as
the cabling table. Only do this if they ask. Most CCNA students use PT.

## Mermaid topology diagram template
```mermaid
graph LR
  PC1[PC-Sales<br/>VLAN 10] --- SW1
  PC2[PC-IT<br/>VLAN 20] --- SW1
  SW1[SW1<br/>2960] -- "G0/1 ↔ G0/0<br/>trunk" --- R1[R1<br/>2911]
  R1 -- "G0/1 ↔ G0/1<br/>10.0.0.0/30" --- R2[R2<br/>2911]
  R2 --- PC3[PC-Branch]
```
Label every link with both port names and, for routed links, the subnet.
That label is what students need when cabling.
