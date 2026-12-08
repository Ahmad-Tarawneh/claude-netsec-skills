# IOS configuration building blocks

These are verified building blocks written in Packet Tracer-compatible syntax.
Combine them per device, then replace every `<PLACEHOLDER>` with values from
the addressing plan. Write each device's config as a paste-able script:
`enable` → `configure terminal` → blocks → `end` → `copy running-config startup-config`.

## Contents
1. Base config (every device)
2. VLANs, access and trunk ports
3. Inter-VLAN routing: router-on-a-stick
4. Inter-VLAN routing: Layer 3 switch (SVIs)
5. Switch management
6. DHCP server and relay
7. Static and default routes
8. OSPFv2 (single area)
9. EIGRP
10. NAT / PAT
11. ACLs
12. Port security
13. STP, PortFast, BPDU Guard
14. EtherChannel (LACP)
15. HSRP
16. DHCP snooping + Dynamic ARP Inspection
17. IPv6 basics

---

## 1. Base config (every device)
```
enable
configure terminal
hostname <NAME>
no ip domain-lookup
enable secret <ENABLE-SECRET>
service password-encryption
banner motd # Authorized access only #
line console 0
 password <CONSOLE-PW>
 login
 logging synchronous
 exec-timeout 10 0
exit
```

SSH instead of Telnet. It needs a hostname and a domain name before the key can be generated:
```
ip domain-name <lab.local>
username admin privilege 15 secret <ADMIN-PW>
crypto key generate rsa general-keys modulus 2048
ip ssh version 2
line vty 0 15
 login local
 transport input ssh
 exec-timeout 10 0
exit
```
Note: in a script, `crypto key generate rsa` may ask "How many bits"
interactively on older images. `general-keys modulus 2048` avoids that prompt.

## 2. VLANs, access and trunk ports
```
vlan <ID>
 name <NAME>
exit
interface range FastEthernet0/1 - 10
 switchport mode access
 switchport access vlan <ID>
 spanning-tree portfast
exit
interface GigabitEthernet0/1
 switchport mode trunk
 switchport trunk native vlan <UNUSED-VLAN>
 switchport trunk allowed vlan <ID-LIST>
 switchport nonegotiate
exit
```
- On a Layer 3 switch (3560/3650) you must set `switchport trunk encapsulation dot1q` **before** `switchport mode trunk`. 2960s only support dot1q and reject the command.
- The native VLAN must match on both ends of a trunk, or CDP logs a native VLAN mismatch.
- Shut down unused ports: `interface range Fa0/21 - 24` / `switchport access vlan <BLACKHOLE>` / `shutdown`.

## 3. Inter-VLAN routing: router-on-a-stick
```
interface GigabitEthernet0/0
 no ip address
 no shutdown
exit
interface GigabitEthernet0/0.<ID>
 description <VLAN-NAME>
 encapsulation dot1Q <ID>
 ip address <GATEWAY> <MASK>
exit
```
For the native VLAN subinterface use `encapsulation dot1Q <ID> native`.
The physical parent needs `no shutdown`. Sub-interfaces inherit its state.

## 4. Inter-VLAN routing: Layer 3 switch
```
ip routing
interface Vlan<ID>
 ip address <GATEWAY> <MASK>
 no shutdown
exit
interface GigabitEthernet1/0/24
 description Routed uplink
 no switchport
 ip address <IP> <MASK>
exit
```
An SVI only comes up if the VLAN exists and at least one port in that VLAN
(or a trunk carrying it) is up/up.

## 5. Switch management (Layer 2 switch)
```
interface Vlan<MGMT>
 ip address <SWITCH-IP> <MASK>
 no shutdown
exit
ip default-gateway <ROUTER-IP-IN-MGMT-SUBNET>
```

## 6. DHCP
Server on a router (exclude the gateway and any static addresses first):
```
ip dhcp excluded-address <FIRST> <LAST>
ip dhcp pool <NAME>
 network <NETWORK> <MASK>
 default-router <GATEWAY>
 dns-server <DNS>
 domain-name <lab.local>
exit
```
Relay: when the server is on another subnet, set this on the gateway interface of the client subnet:
```
interface <CLIENT-GATEWAY-IFACE>
 ip helper-address <DHCP-SERVER-IP>
```
In Packet Tracer, set PCs to DHCP under Desktop → IP Configuration.

## 7. Static and default routes
```
ip route <DEST-NET> <MASK> <NEXT-HOP-IP>
ip route 0.0.0.0 0.0.0.0 <ISP-NEXT-HOP>
ip route <DEST-NET> <MASK> <BACKUP-NEXT-HOP> 10      ! floating static (AD 10)
```
The next hop must be the neighbour's IP on a directly connected link. On
Ethernet, avoid exit-interface-only static routes because they rely on proxy ARP.

## 8. OSPFv2 single area
```
router ospf 1
 router-id <X.X.X.X>
 network <NETWORK> <WILDCARD> area 0
 passive-interface <LAN-IFACE>
 default-information originate          ! only on the edge router with a default route
exit
```
- Wildcard = 255.255.255.255 − subnet mask (/24 → 0.0.0.255, /26 → 0.0.0.63, /30 → 0.0.0.3).
- Make LAN interfaces passive. Never make router-to-router links passive.
- On multi-access segments, the DR/BDR election uses priority (`ip ospf priority`), then the highest router-id.
- Optional authentication on a link:
  `ip ospf authentication message-digest` + `ip ospf message-digest-key 1 md5 <KEY>`.

## 9. EIGRP
```
router eigrp <AS>
 eigrp router-id <X.X.X.X>
 network <NETWORK> <WILDCARD>
 passive-interface <LAN-IFACE>
 no auto-summary
exit
```
The AS number must match on neighbours.

## 10. NAT / PAT (overload)
```
access-list 1 permit <INSIDE-NET> <WILDCARD>
ip nat inside source list 1 interface <OUTSIDE-IFACE> overload
interface <INSIDE-IFACE>
 ip nat inside
interface <OUTSIDE-IFACE>
 ip nat outside
```
Static NAT for a server: `ip nat inside source static <PRIVATE-IP> <PUBLIC-IP>`.
Check with `show ip nat translations` (generate traffic first).

## 11. ACLs
Standard (source only): place as close to the **destination** as possible.
```
ip access-list standard <NAME>
 permit <NET> <WILDCARD>
 deny any
exit
```
Extended: place as close to the **source** as possible.
```
ip access-list extended <NAME>
 permit tcp <SRC> <SRC-WILD> host <SERVER> eq 80
 permit icmp <SRC> <SRC-WILD> any echo
 deny ip any any
exit
interface <IFACE>
 ip access-group <NAME> in
```
Order matters: the first match wins. Every ACL ends with an implicit
`deny any`. Remember that return traffic must also be permitted.

## 12. Port security
```
interface <ACCESS-PORT>
 switchport mode access
 switchport port-security
 switchport port-security maximum 2
 switchport port-security mac-address sticky
 switchport port-security violation restrict    ! or shutdown / protect
```
Recover an err-disabled port: `shutdown` then `no shutdown`.

## 13. STP, PortFast, BPDU Guard
```
spanning-tree mode rapid-pvst
spanning-tree vlan <ID> root primary        ! on the intended root
interface <ACCESS-PORT>
 spanning-tree portfast
 spanning-tree bpduguard enable
```

## 14. EtherChannel (LACP)
```
interface range GigabitEthernet0/1 - 2
 channel-group 1 mode active
exit
interface Port-channel1
 switchport mode trunk
```
Every member port must have identical speed, duplex, mode and VLANs.
`active`/`passive` = LACP, `desirable`/`auto` = PAgP, `on` = static.

## 15. HSRP
```
interface <LAN-IFACE>
 standby version 2
 standby <GROUP> ip <VIRTUAL-GW>
 standby <GROUP> priority 110
 standby <GROUP> preempt
```
Hosts use the virtual IP as their gateway. The group number must match on both routers.

## 16. DHCP snooping + DAI
```
ip dhcp snooping
ip dhcp snooping vlan <IDS>
no ip dhcp snooping information option
interface <UPLINK-TO-DHCP-SERVER>
 ip dhcp snooping trust
ip arp inspection vlan <IDS>
interface <UPLINK>
 ip arp inspection trust
```

## 17. IPv6 basics
```
ipv6 unicast-routing
interface <IFACE>
 ipv6 address <PREFIX>::1/64
 ipv6 address FE80::1 link-local
 no shutdown
ipv6 route ::/0 <NEXT-HOP>
```
OSPFv3: `ipv6 router ospf 1` / `router-id <X.X.X.X>`, then on each
interface `ipv6 ospf 1 area 0`.
