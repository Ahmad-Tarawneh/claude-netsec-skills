# Verification commands: what "working" looks like

Put a "Verify" section in every lab. Each topic lists the command and what
the student should see when it works.

| Topic | Command | Expected when working |
|---|---|---|
| Interfaces | `show ip interface brief` | Every used interface `up up` with the planned IP |
| VLANs | `show vlan brief` | Each VLAN listed with the right access ports |
| Trunks | `show interfaces trunk` | Trunk port `trunking`, native VLAN as planned, VLANs listed under "allowed and active" |
| Switchport detail | `show interfaces <port> switchport` | Administrative/Operational mode correct |
| Sub-interfaces | `show ip interface brief` / `show vlans` (router) | Each `Gx/x.N` up/up; dot1Q tag N |
| Routing table | `show ip route` | `C`/`L` for connected, `O` (OSPF), `D` (EIGRP), `S` (static), `S*` default |
| OSPF neighbours | `show ip ospf neighbor` | Each neighbour in `FULL` state (or `2WAY` for DROTHER↔DROTHER) |
| OSPF interfaces | `show ip ospf interface brief` | Expected interfaces, area and cost |
| OSPF overview | `show ip protocols` | Router ID, networks, passive interfaces |
| EIGRP | `show ip eigrp neighbors` | Neighbours listed with an uptime that keeps increasing |
| DHCP | `show ip dhcp binding` / PC `ipconfig` | PCs get an address from the right pool and the right gateway |
| DHCP pools | `show ip dhcp pool` | Leased addresses count > 0 |
| NAT | `show ip nat translations` / `show ip nat statistics` | Inside local ↔ inside global entries after a ping |
| ACL | `show access-lists` | Hit counters (`matches`) rising on the expected lines |
| Port security | `show port-security interface <port>` | Status `Secure-up`, sticky MAC learned |
| STP | `show spanning-tree vlan <id>` | Expected root bridge, port roles/states |
| EtherChannel | `show etherchannel summary` | Port-channel flags `SU`, members `P` |
| HSRP | `show standby brief` | One `Active` and one `Standby` per group |
| SSH | `show ip ssh` / `ssh -l admin <ip>` from a PC | `SSH Enabled - version 2.0`, login works |
| End-to-end | PC `ping <remote-PC>` / `tracert <ip>` | Replies. The tracert path shows the expected hops |
| CDP | `show cdp neighbors` | Neighbours on the expected local/remote ports |

## Final connectivity test matrix
End every lab with a table the student fills in:

| From | To | Expected | Result |
|---|---|---|---|
| PC-Sales | Gateway (192.168.10.1) | ✅ reply | |
| PC-Sales | PC-IT | ✅ reply (inter-VLAN) | |
| PC-Sales | Branch PC | ✅ reply (routed) | |
| PC-Guest | Server | ❌ blocked by ACL | |

Write the expected result for each row from the lab's own design. Include at
least one row that should be blocked when the lab has ACLs.

## Packet Tracer tips
- The first ping often loses 1–2 packets while ARP resolves. That is normal.
- Use **Simulation mode** with event filters (ICMP, DHCP, OSPF) to watch packets hop by hop.
- If OSPF takes a while to converge, press **Fast Forward Time** (Alt+D).
- In PT, `show running-config | section <x>` may be unsupported on some images. Use `show running-config` and scroll.
