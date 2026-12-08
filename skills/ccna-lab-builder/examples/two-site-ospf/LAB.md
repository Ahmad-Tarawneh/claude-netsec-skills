# Lab: Two-Site Network with Router-on-a-Stick, DHCP Relay and OSPF

> Platform: Cisco Packet Tracer 8.x · Level: CCNA · Time: ~75 min
> Assumptions: 2911 routers, one 2960 switch, VLSM from 192.168.10.0/24 for HQ, 172.16.20.0/24 for the branch, lab-only passwords.

*Example output of the `ccna-lab-builder` skill. The configs in this folder passed `lab_validator.py` with 0 errors and 0 warnings.*

## Objectives
- Create VLANs and trunking on a switch, using a non-default native VLAN
- Configure inter-VLAN routing with router-on-a-stick
- Run a central DHCP server on HQ-R1 that also serves the branch through DHCP relay
- Connect both sites with single-area OSPF and passive LAN interfaces
- Manage devices over SSH only

## Topology
```mermaid
graph LR
  PCS[PC-Sales<br/>VLAN 10] -- Fa0/1 --- SW1
  PCI[PC-IT<br/>VLAN 20] -- Fa0/11 --- SW1
  SW1[SW1<br/>2960] -- "G0/1 ↔ G0/0<br/>802.1Q trunk" --- R1[R1<br/>2911]
  R1 -- "G0/1 ↔ G0/1<br/>10.0.0.0/30" --- R2[R2<br/>2911]
  R2 -- "G0/0 ↔ Fa0<br/>172.16.20.0/24" --- PCB[PC-Branch]
```

## Device and cabling table
| Device | Model | Port | Connects to | Cable |
|---|---|---|---|---|
| R1 | 2911 | G0/0 | SW1 G0/1 | Copper straight-through |
| R1 | 2911 | G0/1 | R2 G0/1 | Copper cross-over |
| R2 | 2911 | G0/0 | PC-Branch Fa0 | Copper cross-over |
| SW1 | 2960-24TT | Fa0/1 | PC-Sales | Copper straight-through |
| SW1 | 2960-24TT | Fa0/11 | PC-IT | Copper straight-through |

## Addressing table
| Device | Interface | IP address | Mask | Gateway | VLAN |
|---|---|---|---|---|---|
| R1 | G0/0.10 | 192.168.10.1 | 255.255.255.192 | — | 10 |
| R1 | G0/0.20 | 192.168.10.65 | 255.255.255.224 | — | 20 |
| R1 | G0/0.99 | 192.168.10.97 | 255.255.255.248 | — | 99 |
| R1 | G0/1 | 10.0.0.1 | 255.255.255.252 | — | |
| R2 | G0/0 | 172.16.20.1 | 255.255.255.0 | — | |
| R2 | G0/1 | 10.0.0.2 | 255.255.255.252 | — | |
| SW1 | VLAN 99 | 192.168.10.98 | 255.255.255.248 | 192.168.10.97 | 99 |
| PC-Sales | NIC | DHCP | | | 10 |
| PC-IT | NIC | DHCP | | | 20 |
| PC-Branch | NIC | DHCP | | | |

## VLAN table
| VLAN | Name | Subnet | Gateway | Ports |
|---|---|---|---|---|
| 10 | SALES | 192.168.10.0/26 | 192.168.10.1 | Fa0/1–10 |
| 20 | IT | 192.168.10.64/27 | 192.168.10.65 | Fa0/11–20 |
| 99 | MGMT | 192.168.10.96/29 | 192.168.10.97 | SVI only |
| 999 | NATIVE-UNUSED | — | — | Trunk native |

## Part 1: Basic device settings
1. On every device, set the hostname, disable DNS lookup, set the enable secret `class`, and protect the console with `cisco`.
2. Create local user `admin` / `cisco`, set domain `lab.local`, generate 2048-bit RSA keys and allow **only SSHv2** on the vty lines.

## Part 2: Switching
1. Create VLANs 10, 20, 99 and 999 with the names in the VLAN table.
2. Assign Fa0/1–10 to VLAN 10 and Fa0/11–20 to VLAN 20 as access ports with PortFast.
3. Make G0/1 a trunk: native VLAN 999, allowed VLANs 10, 20, 99, 999, DTP disabled.
4. Give SW1 its management IP on VLAN 99 and a default gateway.

## Part 3: Inter-VLAN routing
1. Bring up R1 G0/0 with no IP address.
2. Create sub-interfaces .10, .20 and .99 with 802.1Q encapsulation and the gateway IPs.

## Part 4: DHCP
1. On R1, exclude the first addresses of each pool, then create pools SALES, IT and BRANCH.
2. On R2 G0/0, relay DHCP requests to R1 (`10.0.0.1`).
3. Set every PC to DHCP and confirm it gets an address in the right subnet.

## Part 5: OSPF
1. Configure OSPF process 1 on R1 (router-id 1.1.1.1) and R2 (router-id 2.2.2.2). Advertise every connected network in area 0.
2. Make all LAN-facing interfaces passive.

## Verification
| Check | Command | Expected |
|---|---|---|
| Interfaces | `show ip interface brief` | All used interfaces `up up` |
| Trunk | `show interfaces trunk` (SW1) | G0/1 trunking, native 999, VLANs 10,20,99,999 |
| VLANs | `show vlan brief` (SW1) | Ports in VLAN 10 / 20 |
| OSPF | `show ip ospf neighbor` (R1) | 2.2.2.2 in `FULL` state |
| Routes | `show ip route ospf` (R2) | `O` routes for the three 192.168.10.x subnets |
| DHCP | `show ip dhcp binding` (R1) | One lease per PC |
| SSH | `ssh -l admin 192.168.10.98` from PC-IT | Login succeeds |

## Connectivity test matrix
| From | To | Expected | Result |
|---|---|---|---|
| PC-Sales | 192.168.10.1 | ✅ reply | |
| PC-Sales | PC-IT | ✅ reply (inter-VLAN) | |
| PC-Sales | PC-Branch | ✅ reply (via OSPF) | |
| PC-Branch | 192.168.10.98 (SW1) | ✅ reply | |
| PC-IT | SW1 via Telnet | ❌ refused (SSH only) | |

## Troubleshooting challenge
Load the configs from `../two-site-ospf-broken/`. Users report:
1. The branch PC shows a `169.254.x.x` address.
2. R1 and R2 never become OSPF neighbours.
3. Nobody in IT can reach anything outside their own switch, and IT PCs that do get a lease can't leave their subnet.
4. The network team can't manage SW1 from the branch.

Find and fix every fault. There are six.

<details><summary>Answer key</summary>

| # | Fault | Found with | Fix |
|---|---|---|---|
| 1 | R2 G0/0 has no `ip helper-address` | `show run int g0/0` on R2 | `ip helper-address 10.0.0.1` |
| 2 | R2 G0/1 mask is /24 instead of /30 | `show ip int brief`, `show run int g0/1` | `ip address 10.0.0.2 255.255.255.252` |
| 3 | R2 advertises its networks in area 1 | `show ip protocols` | Put both networks in area 0 |
| 4 | VLAN 20 missing from the trunk's allowed list | `show interfaces trunk` | `switchport trunk allowed vlan add 20` |
| 5 | IT pool `default-router` is 192.168.10.1 | `show run \| s dhcp pool IT` | `default-router 192.168.10.65` |
| 6 | SW1 `ip default-gateway` is 192.168.10.1 (wrong subnet) | `show run \| i default-gateway` | `ip default-gateway 192.168.10.97` |

`lab_validator.py ../two-site-ospf-broken` reports all six.
</details>

<details><summary>Solution configs</summary>

See `R1.txt`, `R2.txt` and `SW1.txt` in this folder.
</details>

## Reflection questions
1. Why is the trunk's native VLAN set to an unused VLAN instead of VLAN 1?
2. Why must the parent interface G0/0 be `no shutdown` even though it has no IP?
3. The DHCP server is on R1, but the branch PC is two hops away. Which device converts the broadcast into a unicast, and why is that necessary?
4. What would happen if R1 G0/1 were made passive in OSPF?
5. Why does the Sales subnet use a /26 while IT uses a /27?
