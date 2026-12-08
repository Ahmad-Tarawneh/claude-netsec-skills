import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKILL = ROOT / "skills" / "network-config-auditor"
sys.path.insert(0, str(SKILL / "scripts"))

import audit  # noqa: E402


def ids(report):
    return {f.id for f in report.findings}


def run(text, **kw):
    return audit.audit_text(text, **kw)


# ---------------------------------------------------------------- examples

def test_insecure_router_catches_the_big_ones():
    r = run((SKILL / "examples/insecure-router.cfg").read_text())
    assert r.platform == "cisco-ios" and r.device == "BRANCH-RTR1"
    for must in ("IOS-001", "IOS-004", "IOS-011", "IOS-012", "IOS-020",
                 "IOS-030", "IOS-031", "IOS-070", "IOS-071"):
        assert must in ids(r), must
    assert r.grade == "F"


def test_hardened_router_is_clean():
    r = run((SKILL / "examples/hardened-router.cfg").read_text())
    assert r.findings == [], [f.title for f in r.findings]
    assert r.score == 100


def test_insecure_switch_layer2():
    r = run((SKILL / "examples/insecure-switch.cfg").read_text())
    assert {"IOS-060", "IOS-061", "IOS-062", "IOS-063", "IOS-003"} <= ids(r)
    dtp = next(f for f in r.findings if f.id == "IOS-060")
    assert "2 switchport" in dtp.title


def test_iptables_bad_and_good():
    bad = run((SKILL / "examples/web-server-bad.rules").read_text())
    assert bad.platform == "iptables"
    assert {"IPT-001", "IPT-020", "IPT-030"} <= ids(bad)
    ports = {f.title for f in bad.findings if f.id == "IPT-020"}
    assert any("3306" in t for t in ports) and any("6379" in t for t in ports)
    good = run((SKILL / "examples/web-server-good.rules").read_text())
    assert good.findings == []


# ---------------------------------------------------------------- ACL shadowing

def test_permit_before_deny_is_high():
    cfg = "ip access-list extended X\n permit ip any any\n deny tcp any any eq 23\n"
    r = run(cfg, platform="cisco-ios")
    sh = [f for f in r.findings if f.id == "IOS-071"]
    assert sh and sh[0].severity == "high"


def test_subnet_shadow_standard_acl():
    cfg = ("access-list 10 permit 10.0.0.0 0.255.255.255\n"
           "access-list 10 deny 10.1.2.3\n")
    r = run(cfg, platform="cisco-ios")
    assert [f.severity for f in r.findings if f.id == "IOS-071"] == ["high"]


def test_non_overlapping_entries_not_shadowed():
    cfg = ("ip access-list extended X\n"
           " permit tcp 10.0.0.0 0.0.0.255 any eq 80\n"
           " deny tcp 10.0.1.0 0.0.0.255 any eq 80\n"
           " deny tcp 10.0.0.0 0.0.0.255 any eq 443\n")
    r = run(cfg, platform="cisco-ios")
    assert "IOS-071" not in ids(r)


def test_port_names_and_ranges():
    cfg = ("ip access-list extended X\n"
           " permit tcp any any range 20 25\n"
           " deny tcp any host 1.1.1.1 eq telnet\n")
    r = run(cfg, platform="cisco-ios")
    assert any(f.id == "IOS-071" and f.severity == "high" for f in r.findings)


def test_complex_entry_never_shadows():
    cfg = ("ip access-list extended X\n"
           " permit tcp any any established\n"
           " deny tcp any any eq 22\n")
    r = run(cfg, platform="cisco-ios")
    assert "IOS-071" not in ids(r)


def test_noncontiguous_wildcard_is_safe():
    cfg = ("access-list 101 permit ip 10.0.0.0 0.255.0.255 any\n"
           "access-list 101 deny ip host 10.1.1.1 any\n")
    r = run(cfg, platform="cisco-ios")
    assert "IOS-071" not in ids(r)


def test_iptables_negation_not_used_for_shadowing():
    rules = ("*filter\n:INPUT DROP [0:0]\n"
             "-A INPUT ! -s 10.0.0.0/8 -j DROP\n"
             "-A INPUT -s 10.1.0.0/16 -j ACCEPT\n"
             "-A INPUT -s 192.168.1.0/24 -j ACCEPT\nCOMMIT\n")
    r = run(rules)
    assert "IPT-030" not in ids(r)


def test_iptables_lo_and_state_are_not_unconditional():
    rules = ("*filter\n:INPUT DROP [0:0]\n-A INPUT -i lo -j ACCEPT\n"
             "-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\nCOMMIT\n")
    r = run(rules)
    assert "IPT-010" not in ids(r)


# ---------------------------------------------------------------- behaviour

def test_snippet_skips_absence_checks():
    r = run("ip access-list extended X\n permit tcp any any eq 80\n", platform="cisco-ios")
    assert not ({"IOS-050", "IOS-052", "IOS-053"} & ids(r))
    r2 = run("ip access-list extended X\n permit tcp any any eq 80\n",
             platform="cisco-ios", snippet=False)
    assert {"IOS-050", "IOS-052"} <= ids(r2)


def test_script_format_is_parsed():
    script = ("enable\nconfigure terminal\nhostname R9\nline vty 0 4\n"
              "password x\nlogin\ntransport input telnet\nexit\nend\n")
    r = run(script)
    assert r.device == "R9"
    assert "IOS-011" in ids(r)


def test_prompt_prefixed_lines():
    script = ("R1(config)#hostname R1\nR1(config)#line vty 0 4\n"
              "R1(config-line)#transport input all\nR1(config-line)#exit\n"
              "R1(config)#interface g0/0\n")
    r = run(script)
    assert "IOS-011" in ids(r)


def test_redaction():
    text = ("enable password supersecret\nusername bob password 7 0822455D0A16\n"
            "snmp-server community s3cr3t RO\n")
    red = audit.redact(text)
    for secret in ("supersecret", "0822455D0A16", "s3cr3t"):
        assert secret not in red
    r = run("hostname X\nline vty 0 4\n" + text)
    assert not any("supersecret" in e for f in r.findings for e in f.evidence)


def test_unknown_format_raises():
    try:
        run("hello world\nthis is not a config\n")
    except ValueError:
        return
    raise AssertionError("expected ValueError")


def test_cli_exit_codes_and_json(tmp_path):
    script = SKILL / "scripts/audit.py"
    bad = SKILL / "examples/insecure-router.cfg"
    good = SKILL / "examples/hardened-router.cfg"
    p = subprocess.run([sys.executable, str(script), str(bad), "--fail-on", "high"],
                       capture_output=True, text=True)
    assert p.returncode == 1
    p = subprocess.run([sys.executable, str(script), str(good), "--fail-on", "low",
                        "--format", "json"], capture_output=True, text=True)
    assert p.returncode == 0
    data = json.loads(p.stdout)
    assert data[0]["score"] == 100
    junk = tmp_path / "junk.txt"
    junk.write_text("nothing here")
    p = subprocess.run([sys.executable, str(script), str(junk)], capture_output=True, text=True)
    assert p.returncode == 2
