# Follow-up playbook

## Wireshark moves
| Goal | How |
|---|---|
| See a whole conversation | Right-click a packet → **Follow → TCP Stream** (or UDP/HTTP) |
| Extract downloaded files | **File → Export Objects → HTTP** (also SMB, TFTP, IMF), then hash them: `sha256sum file` |
| Who talked most | **Statistics → Conversations** (IPv4 / TCP tabs, sort by Bytes) |
| Protocol mix | **Statistics → Protocol Hierarchy** |
| All credentials Wireshark found | **Tools → Credentials** (Wireshark 3.0+) |
| Timeline of one host | Filter `ip.addr == X`, then **View → Time Display Format → Seconds Since Beginning of Capture** |
| DNS answers for a name | `dns.qry.name contains "example" && dns.flags.response == 1` |

## tshark one-liners (if the user has Wireshark installed)
```bash
tshark -r cap.pcapng -q -z conv,tcp                       # TCP conversations
tshark -r cap.pcapng -Y dns.flags.response==0 -T fields -e dns.qry.name | sort | uniq -c | sort -rn | head
tshark -r cap.pcapng -Y tls.handshake.type==1 -T fields -e tls.handshake.extensions_server_name
tshark -r cap.pcapng -Y http.request -T fields -e ip.src -e http.host -e http.request.uri
tshark -r cap.pcapng --export-objects http,./http_objects
```

## What to do per finding type

**Cleartext credentials (PCAP-001/002)**
1. Treat the password as compromised: change it, and anywhere it was reused.
2. Replace the protocol: FTP → SFTP/FTPS, Telnet → SSH, POP3/IMAP → POP3S/IMAPS (995/993), SMTP → submission with STARTTLS (587), HTTP → HTTPS, SNMPv1/v2c → SNMPv3 authPriv.
3. On network devices, use `transport input ssh` and turn off the HTTP server.

**Scans (PCAP-010/011/012)**
1. Was it authorised (a pentest or your own scanner)? If not, find the source host: switch port (`show mac address-table address <mac>`) and DHCP lease.
2. Check what the scanner did after: did it connect to any port that answered SYN/ACK?
3. Make sure the ports reported open actually need to be.

**ARP spoofing / gateway change (PCAP-020/021/022)**
1. Find the switch port of the rogue MAC: `show mac address-table address <mac>`.
2. Mitigate: Dynamic ARP Inspection + DHCP snooping on the switch, static ARP for critical hosts, 802.1X.
3. Assume traffic during the window was readable. Check for credentials (PCAP-001) in the same capture.

**DNS tunnelling / DGA (PCAP-030/031/032)**
1. Identify the client that made the queries, and isolate it if the domain isn't recognised.
2. Block the base domain at the DNS resolver or firewall, and look it up on threat-intel sites (VirusTotal, URLhaus).
3. Only allow clients to use the internal resolver (block outbound 53/853 except from it).

**Beaconing / C2 (PCAP-040/041/042/043)**
1. Resolve the destination (DNS names in the evidence), and check its reputation.
2. If unknown: isolate the host, collect the running processes (`netstat -ano` / `ss -tp` → PID), and scan it.
3. Block the IP/domain, and search other hosts' traffic for the same destination.

**Executables, shellcode, shells (PCAP-050/051/052/070/071)**
1. Export the object and hash it. Never run it.
2. A shell or shellcode means a host was exploited: isolate it, preserve memory/disk if possible, rebuild it.
3. Find the initial vector: what did the victim request just before (exploit page, document, vulnerable service)?

**Large uploads (PCAP-060)**
1. Is the destination a known backup or cloud service? Look at the DNS names and SNI.
2. If not, treat it as possible exfiltration: identify the process and the data.

## Defanging
When writing IOCs for others: `http://evil.example/x` → `hxxp://evil[.]example/x`,
`198.51.100.7` → `198[.]51[.]100[.]7`.
