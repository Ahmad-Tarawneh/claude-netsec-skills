<div align="center">

# 🛡️ claude-netsec-skills

**Claude Skills for network engineers, security students and CCNA learners.**
Audit router and firewall configs like a pentester. Build Packet Tracer labs that work the first time.

[![Tests](https://github.com/Ahmad-Tarawneh/claude-netsec-skills/actions/workflows/test.yml/badge.svg)](https://github.com/Ahmad-Tarawneh/claude-netsec-skills/actions/workflows/test.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
![Zero dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)
![Claude Skills](https://img.shields.io/badge/Claude-Skills-D97757)

</div>

---

## Why this exists

Ask any AI to "check my Cisco config" or "make me a CCNA lab" and you get
confident answers with quiet mistakes: a wildcard mask that's off by one, an
OSPF area that doesn't match, an ACL line that can never be reached. In
networking, one wrong number means nothing works, and the student or admin
loses an evening finding out why.

These skills pair Claude's explanations with **deterministic Python engines**
for the parts that must be exactly right:

| | What Claude does | What the engine guarantees |
|---|---|---|
| 🔍 **network-config-auditor** | Explains risk in plain English, reviews context, writes the fix plan | Parses the config, runs 40+ checks, finds **shadowed ACL/firewall rules**, scores the device, redacts secrets |
| 🧪 **ccna-lab-builder** | Designs the topology, writes tasks, diagrams and troubleshooting stories | **Exact VLSM math** and **cross-device validation** of every config before you see it |

No API keys. No dependencies. The scripts also run on their own and in CI.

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

## 🧰 More skills by the same author

| Repo | What it does |
|---|---|
| 📡 [claude-pcap-analyzer](https://github.com/Ahmad-Tarawneh/claude-pcap-analyzer) | Reads packet captures without Wireshark: cleartext passwords, scans, ARP spoofing, DNS tunnelling, beaconing, reverse shells. Validated on 73 real captures |
| 🎣 [claude-phishing-analyzer](https://github.com/Ahmad-Tarawneh/claude-phishing-analyzer) | Offline phishing email triage: SPF/DKIM/DMARC, look-alike domains, link and attachment tricks, Arabic and 7 more languages, UAE/GCC brands. Validated on 300 real phishing emails |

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
Download `network-config-auditor.skill` and `ccna-lab-builder.skill` from the
[`dist/`](dist) folder (or the latest release), then upload them where you
manage skills in Claude's settings. Skills need code execution enabled.

### Just the scripts
Every engine is a single-file, standard-library Python 3.10+ script:
```bash
python3 skills/network-config-auditor/scripts/audit.py router.cfg
python3 skills/ccna-lab-builder/scripts/subnet_planner.py 192.168.1.0/24 Sales:50 IT:20 --links 2
python3 skills/ccna-lab-builder/scripts/lab_validator.py my-lab-configs/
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

---

## 🗂️ Repository layout

```
skills/
├── network-config-auditor/
│   ├── SKILL.md                 # instructions Claude follows
│   ├── scripts/audit.py         # deterministic audit engine
│   ├── references/              # IOS, iptables & multi-vendor checklists
│   └── examples/                # insecure + hardened configs
└── ccna-lab-builder/
    ├── SKILL.md
    ├── scripts/subnet_planner.py   # exact VLSM
    ├── scripts/lab_validator.py    # cross-device checks
    ├── references/                 # config blocks, verification, fault catalog, PT notes
    └── examples/two-site-ospf/     # full sample lab (+ a deliberately broken copy)
tests/                              # 40+ pytest cases, run in CI on Python 3.10-3.13
```

## 🛣️ Roadmap

- [ ] Automated engines for Cisco ASA and MikroTik (currently checklist-driven)
- [ ] nftables parser
- [ ] containerlab / CML topology export from the lab builder
- [ ] IPv6 checks in the validator
- [ ] Arabic translations of lab handouts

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
