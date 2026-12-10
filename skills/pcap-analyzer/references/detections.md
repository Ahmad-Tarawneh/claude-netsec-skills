# Detections: what triggers each finding

| ID | Severity | Trigger | Known false positives |
|---|---|---|---|
| PCAP-001 | high (Telnet: medium) | Login seen in cleartext: FTP/POP3 `USER`+`PASS`, IMAP `LOGIN`, SMTP `AUTH PLAIN`/`AUTH LOGIN`, HTTP `Authorization: Basic`, HTTP form POST with a password-like field, any Telnet session | Lab and CTF traffic (still worth teaching about) |
| PCAP-002 | high if default, else medium | SNMP v1/v2c packet carrying a community string | None. v1/v2c is always cleartext |
| PCAP-003 | low | Session on a cleartext service port (Telnet, FTP, TFTP, POP3, IMAP, SNMP, r-services, VNC) without a recovered login | Internal-only legacy systems |
| PCAP-010 | high | One source sends SYNs to ≥15 ports on one host and ≥50 % get no SYN/ACK | Vulnerability scanners you run yourself |
| PCAP-011 | medium | One source SYNs the same port on ≥15 hosts and ≥60 % get no SYN/ACK | Network discovery and inventory tools |
| PCAP-012 | low | One source pings ≥10 hosts | Monitoring systems |
| PCAP-020 | critical | ARP reply/gratuitous ARP for one IP from ≥2 MACs | NIC replacement or HA failover during the capture |
| PCAP-021 | medium | One MAC answers ARP for ≥3 IPs | Routers doing proxy ARP |
| PCAP-022 | critical with ARP evidence, else high | Public-IPv4 traffic arrives from one MAC, later from another (the gateway changed); critical when the new MAC also uses ≥2 IPs in ARP | Router failover (VRRP/HSRP), captures spanning a network change |
| PCAP-030 | high | ≥15 unique subdomains under one domain, average length ≥20, entropy ≥3.5 bits/char | Some CDNs and anti-virus cloud lookups (e.g. `*.avqs.mcafee.com`), DKIM/DNSBL queries |
| PCAP-031 | medium | One client gets ≥10 NXDOMAIN answers for different names | Typos, broken search-domain config, captive portals |
| PCAP-032 | low | ≥20 DNS TXT queries | Mail servers checking SPF/DKIM |
| PCAP-040 | high (public dst) / medium | ≥4 connection intervals to the same IP:port within ±20 % of the median, median ≥1 s | Update checks, monitoring agents, keep-alives, push notifications |
| PCAP-041 | high | The same random token in POST query strings to ≥2 unrelated domains | Rare: some analytics SDKs |
| PCAP-042 | medium | ≥3 POSTs to the same `.php` script, each with a different random query string | Some web apps with nonce parameters |
| PCAP-043 | medium (random name) / low | HTTP to a host on a frequently abused TLD (`.top`, `.xyz`, `.tk`…) with a random-looking label or deep subdomain | Legitimate small sites on those TLDs |
| PCAP-050 | high | HTTP request for `.exe .dll .scr .ps1 .hta .vbs .jar .bat .msi .lnk .iso .apk …` | Software updates over plain HTTP (still bad practice) |
| PCAP-051 | high | HTTP response body starting with `MZ` (a Windows executable) when no file name gave it away | Same as above |
| PCAP-052 | high (medium for Flash) | HTTP response with an executable, HTA, Java or Flash content type | Pre-2020 Flash ads |
| PCAP-060 | medium | Private host uploads ≥5 MB (configurable) to a public IP in one flow | Backups, cloud sync, video calls |
| PCAP-070 | critical | Bytes match the Metasploit x86 `block_api` shellcode stub | Security training captures (which is often the point) |
| PCAP-071 | critical | Windows `cmd.exe` banner or Unix `uid=… gid=…` output over a TCP stream that isn't SSH/Telnet | Legit remote admin tools in cleartext (rare) |

## What the engine cannot see
- **Encrypted payloads** (HTTPS, SSH, SMB3, QUIC). It only sees metadata: SNI names, sizes, timing.
- **Data split across TCP segments.** Parsing is per packet. Logins and headers almost always fit in one segment, but a huge HTTP header or a shell banner split mid-word can be missed.
- **802.11 radio frames.** WPA-encrypted traffic needs decrypting in Wireshark first.
- **Slow scans** below the thresholds, and anything beyond the capture window.

Say these limits when they matter. A "clean" result means "nothing these
detectors look for", not "this network is safe".

## Validation
Tested against 73 real captures from the *Practical Packet Analysis* sample set
(chrissanders/packets on GitHub). It detected the real ARP poisoning, SYN scan,
cleartext DVWA login, FTP login, RAT beaconing, CryptoWall C2, exploit kit and
Metasploit/Aurora reverse shell, and raised no alarms on 62 benign captures.
Synthetic fixtures (`tools/make_pcap_fixtures.py`) cover every detector and
every supported file format.
