---
name: network-config-auditor
description: Security-audits router, switch and firewall configurations and returns a risk-ranked report with evidence lines and copy-paste fixes. Runs a deterministic engine for Cisco IOS/IOS-XE and Linux iptables (detects Telnet, weak or type-7 passwords, default SNMP communities, open database ports, DTP/native-VLAN issues and shadowed ACL/firewall rules that never match), plus guided manual checklists for Cisco ASA, MikroTik, pfSense, FortiGate, Juniper, nftables and cloud security groups. Use this whenever someone pastes or attaches a running-config, show run output, iptables-save, firewall rules or ACL, or asks to review, harden, audit or check the security of a network device, even if they just say "is this config ok?" or "what's wrong with my ACL?".
---

# Network Config Auditor

Turn a pasted config into a report a network engineer would trust. Every
finding cites the exact line, explains the real-world risk in one or two
sentences, and gives the commands that fix it.

The bundled engine (`scripts/audit.py`) does the deterministic work: parsing,
rule matching, ACL shadow analysis and scoring. Your job is to run it, add the
judgement it cannot make (intent, topology, context), and present the result
clearly. Don't re-derive what the engine already found. Do question it when
context makes a finding wrong.

## Workflow

### 1. Get the config
Accept pasted text or a file. If the user only describes their setup, ask
them for the config itself:
- Cisco: `show running-config` (or `show run | section ...` for part of it)
- Linux: `sudo iptables-save` (and `sudo ip6tables-save`)
- Other vendors: their config export (see `references/other-platforms.md`)

If the config contains real secrets and the user may share the report,
mention that the engine redacts secrets in evidence by default. Running
`audit.py CONFIG --redact-only` prints a sanitized copy they can safely post.

### 2. Run the engine
Save the config to a file, then:

```bash
python3 scripts/audit.py config.txt --format json
```

- `--format md` gives a ready-made markdown report, `json` is best for you to read, `text` is a one-line-per-finding summary.
- The platform is auto-detected. Force it with `--platform cisco-ios|iptables` when detection fails (exit code 2).
- Partial configs are detected automatically: if there is no `hostname` and no `line` section, the "X is missing" checks are skipped. Pass `--snippet` or `--full` to override.
- Several files can be passed at once (e.g. every device in a site).

For platforms the engine does not parse (ASA, MikroTik, pfSense, FortiGate,
Junos, nftables, cloud), read `references/other-platforms.md` and review by
hand using the same severity scale.

### 3. Add the manual review
Read `references/cisco-ios-checks.md` (Part 2) or
`references/iptables-checks.md` (Manual review) and check each item against
the config. These are the things that need context: routing protocol
authentication, DHCP snooping/DAI, ACLs that are referenced but don't exist,
IPv6 left open, Docker bypassing INPUT, and so on. Only report what the config
gives evidence for. If something can't be verified, say so in one line
instead of guessing.

Adjust engine findings when context demands it. A "permit ip any any" at the
end of an *outbound* ACL can be intentional. Telnet in an isolated Packet
Tracer lab is still worth flagging, but it isn't an emergency. When you
change a severity, show the original and say why.

### 4. Write the report
Use this structure. Keep the wording plain: the reader may be a student or a
busy admin.

~~~markdown
# Security audit: <hostname>
**Score: NN/100 (grade X)** · N critical · N high · N medium · N low
<one-sentence verdict: the single most important thing to fix and why>

## Fix these first
<critical + high findings, each:>
### 1. <title>  (`ID`, severity)
**Risk:** <what an attacker can actually do, 1-2 sentences>
**Evidence:** `L23: transport input telnet ssh`
**Fix:**
```
<exact commands, in config-mode order>
```

## Also recommended
<medium/low findings as a compact table: Severity | Finding | Fix>

## Manual review notes
<findings from the checklist, plus "could not verify" items>

## Remediation script
<all fixes merged into one paste-able block, grouped by config section,
 with placeholders like <ADMIN-SUBNET> clearly marked>

## Verify after applying
<show commands that prove each fix worked, e.g. `show ip ssh`,
 `show access-lists OUTSIDE-IN`, `iptables -L -n -v --line-numbers`>
~~~

For a short config with only a couple of issues, drop the headings and
answer conversationally. The structure is for real audits, not for a
three-line ACL.

### 5. Safety notes to include when relevant
- **Remote lock-out.** Changing vty, AAA or firewall default policies over the same SSH session can lock the user out. Suggest `reload in 10` (Cisco) or an `at`-scheduled `iptables-restore` rollback (Linux) before applying, then `reload cancel` once access is confirmed.
- **Placeholders.** Never invent real passwords, community strings or subnets. Use `<STRONG-PASSWORD>`, `<ADMIN-SUBNET>`, etc.
- **Rule order.** For shadowed rules, show the corrected order, not just "reorder".

## What the score means
It starts at 100 and subtracts critical 25, high 10, medium 4, low 1 (minimum 0).
Grades: A ≥ 90, B ≥ 80, C ≥ 65, D ≥ 50, F < 50. It's a quick progress
indicator for re-auditing after fixes, not a compliance certification.
Say so if the user treats it as one.

## Examples
`examples/` has deliberately insecure and hardened configs for both
platforms. They are useful for demos, and for checking the engine works:
`python3 scripts/audit.py examples/insecure-router.cfg`.

## Scope
This skill reviews configurations the user owns or administers. It is for
hardening and learning. If the request is clearly about breaking into a
device the user does not control, help them secure their own gear instead.
