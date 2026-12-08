# Fault catalog: break-it / fix-it exercises

Pick 2–4 faults matching the lab's topics and difficulty. Give the student
only the **symptom**. Put the fault, how to find it, and the fix in a
separate collapsible "Instructor answer key".

Difficulty: ★ beginner · ★★ intermediate · ★★★ advanced

## Layer 1–2
| # | Diff | Inject | Symptom | Find it with | Fix |
|---|---|---|---|---|---|
| L1 | ★ | `shutdown` on a router LAN interface | Whole VLAN can't ping its gateway | `show ip int brief` → administratively down | `no shutdown` |
| L2 | ★ | Put one PC's port in the wrong VLAN | One PC can't reach its gateway; neighbours can | `show vlan brief` | `switchport access vlan <correct>` |
| L3 | ★★ | Remove a VLAN from `trunk allowed` | All hosts in that VLAN are isolated past the switch | `show interfaces trunk` | `switchport trunk allowed vlan add <id>` |
| L4 | ★★ | Native VLAN mismatch on a trunk | CDP log spam, native VLAN traffic leaks | `show interfaces trunk`, CDP messages | Match `native vlan` on both ends |
| L5 | ★★ | Set the trunk port to `switchport mode access` on one side | Only one VLAN works across the link | `show interfaces <p> switchport` | `switchport mode trunk` |
| L6 | ★★ | Port-security violation shutdown (add a second PC) | Port is err-disabled | `show port-security int`, `show int status` | Remove the rogue device, `shutdown`/`no shutdown` |
| L7 | ★★★ | EtherChannel: one member in `mode on`, the other `active` | Channel down, members suspended | `show etherchannel summary` | Same mode family on both ends |
| L8 | ★★★ | Change root bridge priority on an access switch | Sub-optimal path, uplink blocked | `show spanning-tree` | `spanning-tree vlan X root primary` on the right switch |

## Layer 3 / addressing
| # | Diff | Inject | Symptom | Find it with | Fix |
|---|---|---|---|---|---|
| A1 | ★ | Wrong default gateway on a PC | PC pings its LAN but nothing beyond | PC `ipconfig` | Correct the gateway |
| A2 | ★ | Wrong subnet mask on one end of a /30 | Neighbours can't ping each other | `show ip int brief`, `show run int` | Match the masks |
| A3 | ★★ | Wrong `encapsulation dot1Q` tag on a sub-interface | One VLAN can't reach its gateway | `show run int g0/0.X`, `show vlans` | Fix the tag |
| A4 | ★★ | Duplicate IP on two PCs | Intermittent connectivity, `%IP-4-DUPADDR` | ARP table / log | Re-address one host |
| A5 | ★★ | Wrong `ip default-gateway` on a switch | Can't SSH to the switch from another subnet | `show run \| i default-gateway` | Correct the gateway |

## Routing
| # | Diff | Inject | Symptom | Find it with | Fix |
|---|---|---|---|---|---|
| R1 | ★ | Static route with a wrong next hop | Remote network unreachable | `show ip route`, `show run \| i ip route` | Correct the next hop |
| R2 | ★★ | OSPF network statement with a wrong wildcard | Interface not in OSPF, network missing on peers | `show ip ospf interface brief` | Fix the wildcard |
| R3 | ★★ | OSPF area mismatch on a link | No neighbour, "mismatched area" in debug | `show ip ospf neighbor` empty, `show ip protocols` | Same area both ends |
| R4 | ★★ | `passive-interface` on the router-to-router link | No adjacency | `show ip protocols` lists it as passive | `no passive-interface` |
| R5 | ★★★ | Duplicate OSPF router-id | Adjacency flaps / not formed, log message | `show ip protocols` | Unique router-id + `clear ip ospf process` |
| R6 | ★★★ | Mismatched hello/dead timers | No adjacency | `show ip ospf interface` | Match the timers |
| R7 | ★★ | EIGRP AS number mismatch | No neighbours | `show ip eigrp neighbors` | Same AS |
| R8 | ★★★ | Missing `default-information originate` | Internal routers lack a default route | `show ip route` (no `O*E2`) | Add it on the edge router |

## Services
| # | Diff | Inject | Symptom | Find it with | Fix |
|---|---|---|---|---|---|
| S1 | ★ | Gateway not excluded from the DHCP pool | Rare IP conflict with the gateway | `show ip dhcp conflict` | `ip dhcp excluded-address` |
| S2 | ★★ | Missing `ip helper-address` on the remote LAN | Remote PCs get 169.254.x.x | PC `ipconfig`, `show ip dhcp binding` | Add the helper on the client-side gateway |
| S3 | ★★ | Wrong `default-router` in a pool | PCs get an IP but can't leave the subnet | PC `ipconfig` | Fix `default-router` |
| S4 | ★★ | NAT `ip nat inside`/`outside` swapped | No translations, Internet unreachable | `show ip nat statistics` | Correct the interface roles |
| S5 | ★★ | Extended ACL applied in the wrong direction | Allowed traffic blocked, or blocked traffic allowed | `show access-lists` counters, `show ip int` | Correct the `in`/`out` direction |
| S6 | ★★★ | ACL line order: deny below a broader permit | The block doesn't work | `show access-lists` (deny has 0 matches) | Re-order the ACL |
| S7 | ★★ | `transport input telnet` only, no SSH | SSH refused | `show ip ssh`, `show run \| s line vty` | `transport input ssh` + keys |
| S8 | ★★ | No `crypto key generate rsa` | `SSH Disabled` | `show ip ssh` | Generate keys (needs a domain name) |

## Writing the exercise
For each injected fault, write:
1. **Scenario line** (student-facing): what users report, e.g. "Users in the IT department say they can't reach the file server."
2. **Hints** (optional, collapsible): which layer to look at first.
3. **Answer key** (instructor): the fault, the command that reveals it, the fix and *why* it broke.

Before handing the lab out, run `lab_validator.py` on the broken configs.
It should report the faults you injected that it can detect. That confirms
the faults are real, and that nothing else is broken by accident.
