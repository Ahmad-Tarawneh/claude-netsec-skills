# Cisco IOS / IOS-XE checks

Two parts: what `audit.py` checks automatically, and what you must review by
hand because it needs context (topology, intent, IOS version).

## Part 1: Automated checks (audit.py)

| ID | Severity | What it catches | Why it matters |
|---|---|---|---|
| IOS-001 | critical / medium | `enable password` (critical if no `enable secret`) | Clear text or reversible type 7 |
| IOS-002 | high | No enable secret at all | Anyone on a line becomes admin |
| IOS-003 | low | Type 5 (MD5) secrets | Crackable offline; prefer type 9 scrypt |
| IOS-004 | critical / high | `username x password` (type 0 / type 7) | Type 7 decodes instantly |
| IOS-005 | low | No `service password-encryption` with plain line passwords | Shoulder-surfing, leaked backups |
| IOS-006 | low | No `security passwords min-length` | Weak passwords allowed |
| IOS-010 | high | vty with no `transport input` | Default may include Telnet |
| IOS-011 | critical | vty allows `telnet` or `all` | Credentials in clear text |
| IOS-012 | critical | vty `no login` | Shell for anyone who can reach it |
| IOS-013 | medium | vty without `access-class` | Management reachable from anywhere |
| IOS-014 | medium | `exec-timeout 0 0` | Sessions never close |
| IOS-015 | medium | Console has no password | Physical access = admin |
| IOS-016 | medium | SSH used but `ip ssh version 2` missing | SSHv1 is broken |
| IOS-017 | low | No `login block-for` | No brute-force throttling |
| IOS-020 | high | `ip http server` | Clear-text web UI, CVE history (CVE-2023-20198) |
| IOS-021 | low | `ip http secure-server` | Attack surface if unused |
| IOS-030 | critical | SNMP community `public`/`private`/etc. | First thing scanners try |
| IOS-031 | high | SNMP RW community | Remote config rewrite |
| IOS-032 | medium | SNMP community without ACL | Anyone can poll |
| IOS-033 | low | SNMP v1/v2c | No encryption; prefer v3 authPriv |
| IOS-040 | medium | small-servers, finger, pad, bootp, source-route, service config | Legacy attack surface |
| IOS-050 | medium | No `logging host` | Logs lost on compromise/reload |
| IOS-051 | low | No log timestamps | Cannot build a timeline |
| IOS-052 | low | No NTP | Logs cannot be correlated |
| IOS-053 | low | No login banner | Legal notice missing |
| IOS-054 | info | No `aaa new-model` | No central AAA/accounting |
| IOS-060 | medium | Switchports without explicit mode / dynamic | DTP switch-spoofing → all VLANs |
| IOS-061 | medium | Trunk native VLAN 1 | Double-tag VLAN hopping |
| IOS-062 | low | Trunk without `switchport nonegotiate` | DTP still advertised |
| IOS-063 | low | Access port without port-security | MAC flooding |
| IOS-070 | high | ACL entry permitting any → any | ACL does nothing past this line |
| IOS-071 | high / medium / low | Shadowed ACL entry | Earlier line wins; intended deny/permit never runs |

Absence checks (IOS-002, 006, 016, 017, 050–054) are skipped automatically for
snippets (no `hostname` and no `line` section) or with `--snippet`.

The shadow analysis handles numbered and named ACLs, `host`/`any`/wildcards,
`eq`/`range`/`gt`/`lt` ports and common port names. Entries with options it
does not model (`established`, ICMP types, object-groups, non-contiguous
wildcards) can still be detected as *shadowed*, but are never used as the
shadowing line, so it does not report false positives.

## Part 2: Manual review (do these yourself)

Read the config and check each item. Only report a finding when the config
gives evidence for it. Say "could not verify" when it depends on something
you can't see.

### Management plane
- **Management VRF / dedicated interface.** Is management traffic separated from user traffic?
- **AAA server redundancy.** If `aaa authentication login default group tacacs+` is used, is there a `local` fallback? Without it, a TACACS outage locks everyone out.
- **Privilege levels.** Are there `privilege exec level` commands that hand risky commands (`configure`, `debug`) to low-privilege users?
- **`ip ssh` hardening.** Check `ip ssh time-out`, `authentication-retries`, and the key size: RSA should be ≥ 2048 (`crypto key generate rsa modulus 2048`).
- **SCP vs TFTP.** `ip scp server enable` is fine. TFTP or FTP for config archive sends the config in clear text.
- **`archive` / `kron` jobs** that copy configs to TFTP servers.

### Control plane
- **Routing protocol authentication.** OSPF (`ip ospf authentication message-digest` or key-chain SHA), EIGRP (key chain), BGP (`neighbor x password`, or TTL security). Unauthenticated routing lets anyone on the segment inject routes.
- **Passive interfaces.** OSPF/EIGRP should be `passive-interface` on user-facing LANs, or every PC can form an adjacency.
- **CoPP.** Is there a `control-plane` service-policy? Without it, the CPU can be flooded.
- **`no ip redirects`, `no ip unreachables`, `no ip proxy-arp`** on Internet-facing interfaces.
- **uRPF.** `ip verify unicast source reachable-via rx` on edge interfaces stops spoofed sources.
- **CDP/LLDP** on Internet- or customer-facing interfaces (`no cdp enable`). It leaks model, IOS version and IP addresses.

### Data plane / filtering
- **Edge ACL logic.** Does the inbound WAN ACL block RFC 1918 and bogon sources? Does it end in an explicit `deny ip any any log`?
- **ACL applied?** An ACL that exists but is not referenced by `ip access-group`, `access-class` or a policy does nothing. Flag it as dead config.
- **ACL applied but missing?** An `ip access-group X` pointing to a non-existent ACL permits everything on IOS. That is a high-severity finding.
- **NAT exposure.** `ip nat inside source static` statements publish internal hosts. Check each one is intended and filtered.

### Switching (Layer 2)
- **DHCP snooping** (`ip dhcp snooping`, trusted uplinks only) blocks rogue DHCP servers.
- **Dynamic ARP Inspection** (`ip arp inspection vlan`) blocks ARP spoofing / MITM. It needs DHCP snooping.
- **BPDU Guard** on access ports (`spanning-tree portfast` + `bpduguard enable`, or the global default) stops rogue switches.
- **Root Guard** on ports that should never lead to the root bridge.
- **Unused ports** should be `shutdown` and moved to a black-hole VLAN.
- **VTP.** `vtp mode transparent` or `off`, or VTPv3 with a password. A rogue VTP server with a higher revision can wipe all VLANs.
- **Voice VLAN / 802.1X** where applicable.

### Version & lifecycle
- `version` line: is the release end-of-support? If you can, check the Cisco PSIRT advisories for that train. Recommend checking it if you can't.

## Severity guide

- **critical** – Directly gives an attacker admin access or the full config, with no other weakness needed.
- **high** – A serious exposure or a broken control. It is exploitable remotely, or it defeats a security policy.
- **medium** – Weakens defence in depth, or needs another condition to be exploited.
- **low** – Hardening best practice.
- **info** – Worth knowing. Not wrong in a lab.

Keep a finding's severity unless the user's context proves it wrong (for example "this is an isolated lab"). Even then, show the original severity and explain why you adjusted it.
