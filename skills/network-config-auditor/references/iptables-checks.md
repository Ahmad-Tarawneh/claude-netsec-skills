# Linux iptables checks

Input should be `iptables-save` output (preferred) or a list of `iptables -A ...`
commands. Ask the user for `sudo iptables-save` (and `sudo ip6tables-save`)
rather than `iptables -L`, which hides interface and module details.

## Automated checks (audit.py)

| ID | Severity | What it catches |
|---|---|---|
| IPT-000 | high | No filter rules at all |
| IPT-001 | high (INPUT) / medium (FORWARD) | Default policy ACCEPT with no final catch-all DROP/REJECT |
| IPT-002 | low | Default-deny INPUT without an ESTABLISHED,RELATED accept (breaks replies) |
| IPT-003 | low | Default-deny INPUT without `-i lo -j ACCEPT` |
| IPT-010 | critical | Unconditional `-j ACCEPT` in INPUT/FORWARD |
| IPT-020 | critical→medium | Risky service ports open to any source (Telnet, Docker API, DBs, RDP, SMB, Redis, SSH…) |
| IPT-030 | high / medium / low | Shadowed rule: an earlier rule already matches all of its traffic |
| IPT-040 | low | No LOG rule anywhere |

Rules containing `!` negation are not used in shadow analysis in either
direction, because negation inverts the match. Rules with extra modules
(`conntrack`, `limit`, `recent`, ICMP types) can be detected as shadowed but are
never used as the shadowing rule.

## Manual review

- **IPv6.** If `ip6tables-save` is empty or all-ACCEPT while IPv4 is locked down, every service is still reachable over IPv6. Treat that as high severity whenever the host has a global IPv6 address.
- **Docker.** Docker inserts its own `DOCKER` and `DOCKER-USER` chains, and published ports (`-p 3306:3306`) bypass INPUT rules completely. User restrictions belong in `DOCKER-USER`. Mention this if you see `DOCKER` chains.
- **UFW / firewalld.** If you see `ufw-*` or `firewalld` chains, recommend auditing with those tools' own commands (`ufw status verbose`, `firewall-cmd --list-all`). Editing raw iptables under them is undone on reload.
- **nftables.** On modern distributions, `nft list ruleset` may hold the real rules. If `iptables-save` shows `# Warning: iptables-legacy tables present`, ask for both.
- **Persistence.** Rules added with `iptables -A` disappear on reboot unless saved (`iptables-persistent`, `netfilter-persistent save`, or `service iptables save`).
- **Rate limiting SSH.** If SSH must be public, suggest `-m recent` throttling or fail2ban, key-only authentication (`PasswordAuthentication no`) and no root login.
- **OUTPUT policy.** An open OUTPUT is normal for servers. On high-security hosts, egress filtering limits what malware can do with the box.
- **ICMP.** Don't blanket-drop ICMP. It breaks Path MTU discovery. Allow types 0, 3, 8 (rate-limited) and 11.

## Baseline ruleset (single-homed server)

```bash
*filter
:INPUT DROP [0:0]
:FORWARD DROP [0:0]
:OUTPUT ACCEPT [0:0]
-A INPUT -i lo -j ACCEPT
-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
-A INPUT -m conntrack --ctstate INVALID -j DROP
-A INPUT -p icmp --icmp-type echo-request -m limit --limit 5/sec -j ACCEPT
-A INPUT -s <ADMIN-NET> -p tcp --dport 22 -j ACCEPT
-A INPUT -p tcp -m multiport --dports 80,443 -j ACCEPT
-A INPUT -m limit --limit 5/min -j LOG --log-prefix "IPT-DROP: "
COMMIT
```

When you give a fix, warn the user about one ordering trap: if they apply
`-P INPUT DROP` over SSH before the ESTABLISHED and SSH accept rules exist,
they lock themselves out. Tell them to use `iptables-restore` with the whole
file at once, or to schedule a rollback first:
`echo "iptables-restore < /root/rules.bak" | at now + 5 minutes`.
