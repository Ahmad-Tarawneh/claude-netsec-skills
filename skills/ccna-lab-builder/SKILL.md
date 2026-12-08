---
name: ccna-lab-builder
description: Builds complete, working Cisco networking labs from a plain-English description such as "3 VLANs, router-on-a-stick, DHCP and OSPF between two sites". Produces a topology diagram, cabling table, exact VLSM addressing plan (calculated by script, not guessed), paste-ready IOS configs for every device, step-by-step student tasks, verification commands, a connectivity test matrix and break-it/fix-it troubleshooting challenges with an answer key. Configs are validated across devices for mask, OSPF area, VLAN, trunk, DHCP and routing mistakes before they are delivered. Use this whenever someone asks for a Packet Tracer, GNS3 or CML lab, CCNA practice, a network topology to configure, an addressing or subnetting plan for a lab, router/switch configs for a small network, or a troubleshooting exercise, even if they don't say "lab".
---

# CCNA Lab Builder

Turn "I want to practise X" into a lab that works the first time it's built.
The hard parts are exact subnet math and consistency between devices, and
LLM-written labs often get both wrong. Two scripts handle them:

- `scripts/subnet_planner.py` computes the VLSM addressing plan exactly.
- `scripts/lab_validator.py` cross-checks all device configs: duplicate IPs, mask and OSPF-area mismatches, passive interfaces facing neighbours, wrong wildcards, trunks missing VLANs, DHCP relay gaps, bad next hops, switch gateways, interfaces left shut down.

Use them every time. A lab with one wrong wildcard mask costs a student an
evening of confusion and teaches them nothing.

## Workflow

### 1. Pin down the requirements
Pull these from the request. Fill gaps with sensible CCNA defaults instead of
asking many questions. Ask at most one short question, and only if the
request is too vague to build anything (e.g. "make me a lab").

| Item | Default if not given |
|---|---|
| Topics | Infer from the request (VLANs, inter-VLAN routing, DHCP, OSPF, ACL, NAT, port security, STP, EtherChannel, HSRP, SSH, IPv6) |
| Platform | Cisco Packet Tracer 8.x (2911 routers, 2960 switches) |
| Level | CCNA (intermediate) |
| Size | The smallest topology that exercises every requested topic |
| Addressing | 192.168.0.0/16 private space for LANs, 10.0.0.0/8 for links, and a planned VLSM, not one /24 per segment |
| Output | Student lab + solution configs + answer key |
| Troubleshooting | 2–3 faults matched to the topics |

State the assumptions you made in one line at the top of the lab.

### 2. Design the topology
Choose the devices, links and VLANs. Keep it realistic: name devices by
role (`HQ-R1`, `BR-SW1`) and VLANs by department. Read
`references/platform-notes.md` for the right models, interface names and
cable types for the target platform.

### 3. Compute the addressing plan
```bash
python3 scripts/subnet_planner.py 192.168.10.0/24 Sales:50 IT:20 Mgmt:5 --links 1 --vlans 10
```
- Each segment is `Name:hosts` (hosts excludes the gateway; the script adds it).
- `--links N` adds /30 router links (`--p2p31` for /31), `--growth 25` reserves headroom, `--json` gives machine-readable output.
- If it errors because the plan does not fit, pick a bigger base network. Don't squeeze.

Use its output verbatim for every IP, mask, wildcard and gateway in the lab.
Never compute subnets by hand.

### 4. Write the configs
Write one file per device into a `configs/` folder (`R1.txt`, `SW1.txt`, ...)
as paste-ready CLI scripts. Build them from the blocks in
`references/config-templates.md`. Rules:
- Start with `enable` / `configure terminal`, end with `end`. Indent sub-mode lines one space.
- Include the base config (hostname, `no ip domain-lookup`, enable secret, console/vty, banner) on every device, plus SSH when the topic list includes security.
- `no shutdown` on every router interface you use, including the parent of router-on-a-stick sub-interfaces.
- Use placeholder-free values: this is a lab, so use simple lab passwords and label them as lab-only (e.g. `class` / `cisco`). Tell students never to reuse them on real gear.
- Add a short `!` comment above each section so students can follow along.

### 5. Validate, fix, repeat
```bash
python3 scripts/lab_validator.py configs/
```
Fix every ERROR and re-run until it reports PASS. Review the WARN items and
fix them unless they are intentional (e.g. an ISP link deliberately left out
of OSPF). The validator also prints an addressing table built from the
configs. Use it in the handout so the table and the configs can't disagree.

If the `network-config-auditor` skill is available and the lab covers
security, run its `audit.py` on the configs and mention the score in the
lab's hardening section.

### 6. Build the troubleshooting challenge
Pick 2–4 faults from `references/fault-catalog.md` that match the lab's
topics and difficulty. Write a broken copy of the affected configs into
`configs-broken/`, then run the validator on it. The faults it can detect
should show up, and nothing else should be broken. Students get only the
symptoms. The answer key gets the fault, how to find it and the fix.

### 7. Write the lab handout
Save it as `LAB.md` (or the format the user asked for) with this structure:

~~~markdown
# Lab: <title>
> Platform: <PT 8.x> · Level: <CCNA> · Time: <~60 min> · Assumptions: <one line>

## Objectives
- <3-6 measurable outcomes, e.g. "Configure router-on-a-stick for 3 VLANs">

## Topology
```mermaid
<diagram with ports and subnets on links>
```

## Device and cabling table
| Device | Model | Port | Connects to | Cable |

## Addressing table
<from lab_validator output + PCs>

## VLAN table (if any)
| VLAN | Name | Subnet | Gateway | Ports |

## Part 1 … Part N: Tasks
<numbered, student-facing steps that say WHAT to achieve and give the key
 commands to look up. Do not paste the whole solution here.>

## Verification
<commands + expected output from references/verification.md>

## Connectivity test matrix
| From | To | Expected | Result |

## Troubleshooting challenge
<symptoms only>

<details><summary>Solution configs</summary>
<each device's config in a code block>
</details>

<details><summary>Answer key: troubleshooting</summary>
<fault, how to find it, fix, why it broke>
</details>

## Reflection questions
<3-5 "why" questions that test understanding, e.g. "Why is the trunk's
 native VLAN set to an unused VLAN?">
~~~

Adapt it to the request: "just give me the configs" means configs plus the
addressing table, not a full handout. An instructor asking for an exam lab
may want the solutions in a separate file.

### 8. Deliver
Deliver `LAB.md`, the `configs/` folder and, if made, `configs-broken/`.
Mention that the configs passed validation. That's the part students and
instructors can't easily check themselves.

## Quality bar
Before delivering, confirm:
- Every IP in the handout appears in the planner output or the validator's addressing table.
- Every wildcard mask is the inverse of its subnet mask.
- Every task in the student section can be verified with a command in the Verification section.
- The diagram, cabling table and configs use the same interface names.
