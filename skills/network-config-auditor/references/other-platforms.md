# Other platforms (manual review checklists)

`audit.py` parses Cisco IOS/IOS-XE and iptables. For the platforms below,
review the config by hand against these lists. Use the same report format and
severity scale as the automated checks. Give your findings IDs with the
platform prefix shown (`ASA-01`, `MT-01`, ...) so the report stays consistent.

Tell the user that these findings come from a manual review, not the engine.

## Cisco ASA / FTD (prefix ASA)
1. `telnet` lines allowing any interface/source → critical. `ssh 0.0.0.0 0.0.0.0 outside` → high.
2. `http server enable` with `http 0.0.0.0 0.0.0.0 outside` (ASDM from the Internet) → high.
3. `access-list ... permit ip any any` applied with `access-group ... in interface outside` → critical.
4. `same-security-traffic permit inter-interface` without a clear reason → medium.
5. Shadowed ACEs. Use the same logic as IOS. Object-groups must be expanded first.
6. `enable password` without `pbkdf2` → high. `username x password y` without `pbkdf2` (pre-9.7) → medium.
7. No `logging enable` / `logging host` → medium. `logging trap` lower than `informational` → low.
8. `crypto ikev1` with `des`, `3des`, `md5` or DH group 1/2/5 → high. Recommend IKEv2 with AES-GCM and DH group 19/20/21.
9. `ssl server-version` / `tls-proto` allowing TLSv1.0/1.1 → medium.
10. `threat-detection` disabled → low.
11. NAT statements exposing internal hosts (`nat (inside,outside) static`). Check that each is intended and filtered.

## MikroTik RouterOS (prefix MT)
1. `/ip service`: `telnet`, `ftp`, `www` or `api` enabled → high. `winbox`/`ssh` without `address=` restriction → medium.
2. `/user`: an `admin` user with no password, or the default `admin` user still present → critical.
3. `/ip firewall filter`: no `chain=input` drop at the end → high. Input must accept established/related, then the admin net, then drop.
4. `/ip dns set allow-remote-requests=yes` without an input rule blocking UDP/TCP 53 from WAN → high (open resolver, used in DDoS amplification).
5. `/ip socks`, `/ip proxy` enabled → high (open proxy).
6. `/tool mac-server`, `/tool mac-server mac-winbox` allowed on all interfaces → medium.
7. `/ip neighbor discovery-settings` on WAN → low.
8. `/system routerboard settings` with `protected-routerboot=disabled` → info.
9. RouterOS version older than 6.49.x / 7.x stable → high (Winbox CVE-2018-14847 and others).
10. `/snmp community` named `public` → critical.

## pfSense / OPNsense (prefix PF) — from `config.xml`
1. WAN rule with source `any` → destination `any` pass → critical.
2. Web GUI (`<webgui>`) on HTTP, or reachable from WAN → high. No `<disablehttpredirect>` is fine.
3. Default `admin` / `pfsense` credentials → critical (ask; you can't see the plaintext).
4. SSH enabled with password authentication (`<sshdkeyonly>` missing) → medium.
5. No `<syslog><remoteserver>` → medium.
6. Anti-lockout rule present while the LAN is untrusted → low.
7. NAT port forwards (`<nat><rule>`) to internal hosts. Check that each is intended. "Filter rule association: pass" bypasses the rule list.
8. Bogon/private network blocking disabled on WAN (`<blockbogons>` / `<blockpriv>` missing) → medium.

## Fortinet FortiGate (prefix FG)
1. `set admin-sport 80` / `set admin-https-redirect disable` → high. Admin access on a WAN interface (`set allowaccess https ssh` on wan1) → high.
2. `config firewall policy` with `set srcaddr "all"`, `set dstaddr "all"`, `set service "ALL"`, `set action accept` → critical.
3. Policies with `set logtraffic disable` → medium.
4. `set trusthost1` not set for admin users → medium.
5. SSL-VPN without MFA (`set two-factor`) → high. Old FortiOS with known SSL-VPN CVEs → critical (ask the user for the version).
6. `set strong-crypto disable` → medium.

## Juniper Junos (prefix JUN)
1. `system services telnet` / `ftp` → critical / high.
2. `system root-authentication plain-text-password` → critical (a hashed `encrypted-password` is fine).
3. No `firewall filter` applied to `lo0` → high (the routing engine is unprotected).
4. `snmp community public` → critical.
5. No `system syslog host` → medium.
6. Routing protocols without authentication (`authentication-key`) → medium.

## nftables (prefix NFT)
Use the same logic as iptables: input chain `policy accept` without a final
drop, unrestricted `tcp dport { 3306, 6379 } accept`, missing `ct state
established,related accept`, missing `iif lo accept`.

## Cloud security groups (prefix CLOUD)
AWS Security Groups, Azure NSGs and GCP firewall rules, exported as JSON:
- `0.0.0.0/0` or `::/0` on 22, 3389, a database port or all ports → high/critical.
- An unused group with wide rules → low (it may be attached later).
- NSG priority ordering creates shadowing just like ACLs.
