<div align="center">

# 🛡️ claude-netsec-skills

**Four Claude Skills for network engineers, security students and CCNA learners.**
Audit router and firewall configs · Build Packet Tracer labs that work the first time ·
Read packet captures without Wireshark · Catch phishing emails without clicking anything.

[![Tests](https://github.com/Ahmad-Tarawneh/claude-netsec-skills/actions/workflows/test.yml/badge.svg)](https://github.com/Ahmad-Tarawneh/claude-netsec-skills/actions/workflows/test.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
![Zero dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)
![Claude Skills](https://img.shields.io/badge/Claude-Skills-D97757)
![Tests](https://img.shields.io/badge/tests-136%20passing-brightgreen)

</div>

---

## Why this exists

Ask any AI to "check my Cisco config", "what's in this pcap?" or "is this
email a scam?" and you get confident answers with quiet mistakes: a wildcard
mask that's off by one, an ACL line that can never be reached, a missed
look-alike domain. In security, one wrong detail matters.

These skills pair Claude's explanations with **deterministic Python engines**
for the parts that must be exactly right:

| | What Claude does | What the engine guarantees |
|---|---|---|
| 🔍 **network-config-auditor** | Explains risk in plain English, reviews context, writes the fix plan | Parses the config, runs 40+ checks, finds **shadowed ACL/firewall rules**, scores the device, redacts secrets |
| 🧪 **ccna-lab-builder** | Designs the topology, writes tasks, diagrams and troubleshooting stories | **Exact VLSM math** and **cross-device validation** of every config before you see it |
| 📡 **pcap-analyzer** | Tells the story of the traffic and what to do next | Parses pcap/pcapng itself (no Wireshark), finds **cleartext passwords, scans, ARP spoofing, DNS tunnelling, beaconing, reverse shells**, gives a Wireshark filter for each |
| 🎣 **phishing-email-analyzer** | Gives a clear verdict and next steps, in your language | Checks SPF/DKIM/DMARC, **look-alike domains**, disguised links, risky attachments, callback scams and pressure language in 8 languages incl. **Arabic**, **offline**: never opens a link |

No API keys. No dependencies. The scripts also run on their own and in CI.
Every engine is **tested on real-world data**, not just examples. See
[How it's tested](#-how-its-tested).

---

## 🔍 Skill 1: Network Config Auditor

Paste a `show running-config` or `iptables-save` and get a risk-ranked report.
Every finding cites the exact line and comes with copy-paste fix commands.

```text
$ python3 audit.py examples/insecure-router.cfg --format text
BRANCH-RTR1 [cisco-ios] score 0/100 grade F
  [CRITICAL] IOS-001 Privileged access protected by 'enable password'
  [CRITICAL] IOS-011 Telnet allowed on 'line vty 0 4'
  [CRITICAL] IOS-012 'line vty 5 15' allows access with no login
  [CRITICAL] IOS-030 Default/guessable SNMP community 'public'
  [HIGH    ] IOS-004 Local user 'admin' uses 'password' instead of 'secret'
  [HIGH    ] IOS-071 Shadowed entry in ACL 'OUTSIDE-IN'
  ...
```

The shadow detector catches the bug most tools and people miss: a rule that
can **never** match because an earlier, broader rule wins first.

```text
### Shadowed entry in ACL 'OUTSIDE-IN'   (IOS-071 · high)
The deny below can never match, so the traffic you meant to block is allowed.
L32: permit ip any any                 ← matches first
L33: deny   tcp any any eq telnet      ← never reached
```

**What it covers**

- **Cisco IOS / IOS-XE** (automated). Covers credentials (type 0/5/7 passwords, enable password), Telnet/SSH, vty access-class, HTTP server, SNMP communities, legacy services, logging/NTP/banner, DTP/native VLAN/port-security, `permit any any`, and ACL shadowing across numbered and named, standard and extended ACLs.
- **Linux iptables** (automated). Covers default-ACCEPT policies, unconditional accepts, databases/Redis/Docker API/RDP/Telnet open to the world, and shadowed rules (negation-aware).
- **Guided manual checklists** for Cisco ASA/FTD, MikroTik RouterOS, pfSense/OPNsense, FortiGate, Juniper Junos, nftables and AWS/Azure/GCP security groups.
- It accepts `show run` output, hand-written CLI scripts, and lines with `R1(config)#` prompts.
- Secrets are redacted in reports by default. `--redact-only` gives you a sanitized config you can post on forums.
- Partial snippets are detected automatically, so a pasted ACL isn't penalised for "missing NTP".

**Use it in CI** to block risky config changes:

```yaml
- run: python3 skills/network-config-auditor/scripts/audit.py configs/*.cfg --fail-on high
```

---

## 🧪 Skill 2: CCNA Lab Builder

Describe what you want to practise and get a complete lab:

> *"Make me a Packet Tracer lab with 3 VLANs, router-on-a-stick, DHCP from a central router and OSPF to a branch office"*

You get:

- 🗺️ A topology diagram (Mermaid), with ports and subnets on every link
- 🔌 Device and cabling tables, with the right PT models, interface names and cable types
- 🧮 An **exact VLSM addressing plan** from `subnet_planner.py`, never guessed
- 📜 Paste-ready configs for every device
- ✅ **Cross-device validation** by `lab_validator.py` before delivery
- 📝 Student tasks, verification commands and a ping test matrix
- 🔧 A break-it/fix-it troubleshooting challenge with an instructor answer key
- 🤔 Reflection questions

The validator catches the mistakes that make labs "just not work":

```text
$ python3 lab_validator.py examples/two-site-ospf-broken/
# Lab validation: ❌ FAIL
3 device(s): R1, R2, SW1 · 6 error(s)
- R1  LAB-003: mask mismatch: R1 Gi0/1 10.0.0.1/30 vs R2 Gi0/1 10.0.0.2/24
- R1  LAB-010: OSPF area mismatch on link R1 Gi0/1 (area 0) ↔ R2 Gi0/1 (area 1)
- SW1 LAB-030: ip default-gateway 192.168.10.1 is not in the management subnet
- SW1 LAB-051: VLAN 20 has access ports but is not allowed on any trunk
- R1  LAB-062: DHCP pool IT default-router is outside the pool network
- R2  LAB-066: clients on Gi0/0 need DHCP from R1, but there is no ip helper-address
```

It also checks for duplicate IPs, network/broadcast addresses used as host
IPs, passive interfaces facing an OSPF neighbour, wildcard masks that match
nothing, static routes with unreachable next hops, EIGRP AS mismatches,
router-on-a-stick parents left shut down, and more.

👉 See a full generated lab: [`examples/two-site-ospf/LAB.md`](skills/ccna-lab-builder/examples/two-site-ospf/LAB.md)

---

## 📡 Skill 3: PCAP Analyzer

Upload a `.pcap`/`.pcapng` from Wireshark, tcpdump or a firewall and ask
*"what happened here?"*. No Wireshark install is needed: the engine reads the file itself.

```text
$ python3 pcap_analyze.py attack-lab.pcap
524 packets · 96.8 KB · 246.1 s · 🔴 2 critical · 🟠 14 high · 🟡 2 medium · 🔵 2 low
critical  ARP spoofing: 10.0.0.1 claimed by 2 MAC addresses
critical  Command shell over the network
high      Cleartext credentials: FTP login        user: bob · secret: h•••••• (7 chars)
high      Port scan: 10.0.0.66 probed 100 ports on 10.0.0.10   (open: 22, 80)
high      Possible DNS tunnelling via exfil-tunnel.net
high      Beaconing: 10.0.0.50 → 203.0.113.80:8443 every ~29.9s
...       Verify in Wireshark: ip.src == 10.0.0.66 && tcp.flags.syn == 1 && tcp.flags.ack == 0
```

- **Recovers logins** from FTP, Telnet, POP3, IMAP, SMTP AUTH, HTTP Basic, HTTP forms and SNMP communities (masked by default).
- **Finds attacks:** port scans and sweeps, ARP spoofing and gateway hijack, DNS tunnelling and DGA lookups, C2 beaconing, malware check-ins, Metasploit shellcode, reverse shells, executable downloads, large uploads.
- **Summarises traffic:** protocols, top talkers, conversations, DNS names, HTTPS sites (TLS SNI) and HTTP requests.
- **Reads** pcap (µs/ns, both byte orders) and pcapng, over Ethernet, VLAN, Linux cooked v1/v2, raw IP and loopback.
- **Gives a Wireshark display filter** for every finding, so you can verify it yourself.

---

## 🎣 Skill 4: Phishing Email Analyzer

Save the suspicious email as `.eml` (Gmail: ⋮ → *Download message*) and ask
*"is this phishing?"*. It never opens links or attachments: a test blocks all
network access during analysis to prove it.

```text
$ python3 analyze_email.py phish-arabic-bank.eml
# 🔴 Likely phishing (risk score 100/100)
From: بنك الإمارات دبي الوطني <alerts@emiratesnbd-ae-secure.com>
Authentication: SPF softfail · DKIM none · DMARC fail
🟠 DMARC failed
🟠 Sender domain imitates Emirates NBD: emiratesnbd-ae-secure.com
🟠 Pressure tactics: credentials, payment, threat, urgency
   threat: "تم تعليق حسابك" · urgency: "عاجل" · credentials: "تحديث بياناتك"
🟡 Shortened link (bit.ly)
```

- **Sender checks:** SPF/DKIM/DMARC, Reply-To hijack (CEO fraud), display-name tricks such as `"PayPal" <x@gmail.com>`, `lRS.GOV` and `Oᥙtlοok` with Greek and Tai Le letters.
- **Look-alike domains:** `paypa1`, `rnicrosoft`, punycode `xn--pple`, brand names inside other domains, and look-alikes of **your own company's domain**.
- **Link checks:** the text shows one site but the link goes to another; raw IPs, shorteners, free hosting and abuse of Bing/Google/LinkedIn redirectors.
- **Attachments:** `invoice.pdf.exe`, macro documents, HTML/SVG login pages, password-protected archives, PDFs with JavaScript, and files whose real type doesn't match their name.
- **Fake-invoice callback scams,** QR-code "quishing", and hidden **instructions aimed at AI assistants**.
- **Pressure language** in English, Arabic, French, German, Portuguese, Spanish, Dutch and Italian.
- **Knows regional brands:** UAE, GCC and Jordan banks, telecoms and government services (Emirates NBD, ADCB, FAB, e&, du, Aramex, UAE PASS, Salik, DEWA, Arab Bank…), plus around 100 global brands.

---

## 🧪 How it's tested

| Skill | Crafted tests | Real-world data |
|---|---|---|
| network-config-auditor | Insecure and hardened router, switch and server configs; ACL shadowing edge cases | – |
| ccna-lab-builder | A working lab plus a copy with 6 planted faults (all 6 found); 200 random VLSM plans checked for overlap | A Layer 3 switch + EIGRP + NAT lab with no false alarms |
| pcap-analyzer | An attack capture with 20 findings, a clean office capture with 0, and 7 file-format variants that must give identical results | **73 real captures** from *Practical Packet Analysis* ([chrissanders/packets](https://github.com/chrissanders/packets)): caught the real ARP poisoning, SYN scan, cleartext logins, RAT beaconing, CryptoWall C2, exploit kit and Metasploit reverse shell; 62 benign captures produced no alarms |
| phishing-email-analyzer | 20 emails: 12 hard legitimate ones (Microsoft sign-in alert, password reset, "URGENT" deadline, sales email, Google Docs share, Arabic bill…) and 8 phishing; **20/20 correct** | **300 real emails** from the [phishing_pot](https://github.com/rf-peixoto/phishing_pot) honeypot: 0 crashes, 70% flagged (most of the rest are spam/casino promos, not phishing) |

The real-world captures and emails are not redistributed here. The synthetic
fixtures are regenerated with `tools/make_pcap_fixtures.py` and
`tools/make_email_fixtures.py`.

---

## 📦 Install

### Claude Code (plugin marketplace)
```bash
/plugin marketplace add Ahmad-Tarawneh/claude-netsec-skills
/plugin install netsec-skills@netsec-skills
```

### Claude Code (manual)
```bash
git clone https://github.com/Ahmad-Tarawneh/claude-netsec-skills
cp -r claude-netsec-skills/skills/* ~/.claude/skills/
```

### Claude.ai / Claude desktop app
Download the `.skill` files you want from the
[`dist/`](dist) folder (or the latest release), then upload them where you
manage skills in Claude's settings. Skills need code execution enabled.

### Just the scripts
Every engine is a single-file, standard-library Python 3.10+ script:
```bash
python3 skills/network-config-auditor/scripts/audit.py router.cfg
python3 skills/ccna-lab-builder/scripts/subnet_planner.py 192.168.1.0/24 Sales:50 IT:20 --links 2
python3 skills/ccna-lab-builder/scripts/lab_validator.py my-lab-configs/
python3 skills/pcap-analyzer/scripts/pcap_analyze.py capture.pcapng
python3 skills/phishing-email-analyzer/scripts/analyze_email.py suspicious.eml
```

---

## 💬 Try these prompts

- "Audit this running-config and give me a hardening script" *(paste config)*
- "Why doesn't my ACL block telnet?" *(paste ACL)*
- "Is my server's iptables safe to expose to the internet?" *(paste `iptables-save`)*
- "Review my MikroTik export for security issues"
- "Build a CCNA lab for EtherChannel and HSRP with a troubleshooting section"
- "Subnet 10.20.0.0/22 for 5 departments of 200, 120, 60, 30 and 10 users plus 4 WAN links"
- "My Packet Tracer lab doesn't work, here are my R1, R2 and SW1 configs" *(the validator finds the fault)*
- "What happened in this capture? Any passwords or attacks?" *(attach a .pcapng)*
- "My CTF gave me this pcap, find the flag traffic" *(attach it)*
- "Is this email from my bank real?" *(attach the .eml)*
- "هل هذا البريد احتيالي؟" *(attach the .eml: answers in Arabic)*

---

## 🗂️ Repository layout

```
skills/
├── network-config-auditor/
│   ├── SKILL.md                 # instructions Claude follows
│   ├── scripts/audit.py         # deterministic audit engine
│   ├── references/              # IOS, iptables & multi-vendor checklists
│   └── examples/                # insecure + hardened configs
├── ccna-lab-builder/
│   ├── SKILL.md
│   ├── scripts/subnet_planner.py   # exact VLSM
│   ├── scripts/lab_validator.py    # cross-device checks
│   ├── references/                 # config blocks, verification, fault catalog, PT notes
│   └── examples/two-site-ospf/     # full sample lab (+ a deliberately broken copy)
├── pcap-analyzer/
│   ├── scripts/pcap_analyze.py     # pcap/pcapng parser + detections
│   ├── references/                 # detection catalog, investigation playbook
│   └── examples/                   # attack-lab.pcap, normal-office.pcapng
└── phishing-email-analyzer/
    ├── scripts/analyze_email.py    # offline .eml analysis + verdict
    ├── references/                 # checks & scoring, export guide, response steps
    └── examples/                   # sample phishing and legitimate emails
tests/                              # 136 pytest cases, run in CI on Python 3.10-3.13
tools/                              # packaging and fixture generators
```

## 🛣️ Roadmap

- [ ] Automated engines for Cisco ASA and MikroTik (currently checklist-driven)
- [ ] nftables parser
- [ ] containerlab / CML topology export from the lab builder
- [ ] IPv6 checks in the validator
- [ ] Arabic translations of lab handouts
- [ ] pcap: TCP stream reassembly, QUIC/HTTP3 metadata, SMB and Kerberos attack detection
- [ ] Phishing: Outlook `.msg` support, more regional brands (send a PR with one line!)

Ideas and PRs are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).

## ⚠️ Disclaimer

These tools review configurations you own or administer, for hardening and
learning. An automated score does not replace a professional security
assessment. Cisco, CCNA, Catalyst and Packet Tracer are trademarks of Cisco
Systems, Inc. This project is not affiliated with or endorsed by Cisco or
Anthropic.

## 📄 License

[MIT](LICENSE) © 2026 Ahmad Altarawneh

If this saved you an evening of debugging, a ⭐ helps others find it.
