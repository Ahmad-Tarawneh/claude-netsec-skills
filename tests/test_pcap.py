import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SKILL = ROOT / "skills" / "pcap-analyzer"
FIX = ROOT / "tests" / "fixtures" / "pcap"
sys.path.insert(0, str(SKILL / "scripts"))

import pcap_analyze as pa  # noqa: E402

ATTACK = str(SKILL / "examples/attack-lab.pcap")
OFFICE = str(SKILL / "examples/normal-office.pcapng")


def run(path, **kw):
    kw.setdefault("upload_mb", 0.05)
    return pa.analyze(path, **kw)


def ids(r):
    return [f["id"] for f in r["findings"]]


def titles(r):
    return " | ".join(f["title"] for f in r["findings"])


@pytest.fixture(scope="module")
def attack():
    return run(ATTACK)


# ---------------------------------------------------------------- baseline

def test_normal_traffic_has_no_findings():
    r = run(OFFICE)
    assert r["file"] == OFFICE
    assert r["findings"] == [], titles(r)
    assert r["packets"] == 88
    assert {n for n, _ in r["tls_sni"]} == {"www.wikipedia.org", "github.com", "mail.google.com",
                                            "www.bbc.co.uk", "outlook.office365.com"}
    assert ("www.wikipedia.org", 1) in [tuple(x) for x in r["dns_queries"]]
    assert any(h["uri"] == "/static/app.js" for h in r["http_requests"])  # .js is not "executable"


# ---------------------------------------------------------------- detections

def test_every_attack_is_detected(attack):
    expected = {"PCAP-001", "PCAP-002", "PCAP-010", "PCAP-012", "PCAP-020", "PCAP-030",
                "PCAP-031", "PCAP-040", "PCAP-041", "PCAP-050", "PCAP-052", "PCAP-060", "PCAP-071"}
    assert expected <= set(ids(attack)), titles(attack)


def test_all_cleartext_logins_found(attack):
    kinds = {f["title"].split(": ", 1)[1] for f in attack["findings"] if f["id"] == "PCAP-001"}
    assert kinds == {"FTP login", "POP3 login", "IMAP LOGIN", "SMTP AUTH LOGIN",
                     "SMTP AUTH PLAIN", "HTTP Basic auth", "HTTP form login", "Telnet session"}
    users = " ".join(e for f in attack["findings"] if f["id"] == "PCAP-001" for e in f["evidence"])
    for user in ("bob", "carol", "alice", "dave", "erin", "admin", "frank"):
        assert f"user: {user}" in users


def test_passwords_are_masked_by_default(attack):
    blob = json.dumps(attack)
    for secret in ("hunter2", "winter2026", "S3cret!", "Passw0rd", "qwerty7", "router123",
                   "Summer2026!", "p4ss"):
        assert secret not in blob, secret
    assert "public" not in json.dumps([f for f in attack["findings"] if f["id"] == "PCAP-002"])


def test_show_secrets_reveals_them():
    blob = json.dumps(run(ATTACK, show_secrets=True), ensure_ascii=False)
    for secret in ("hunter2", "winter2026", "S3cret!", "Passw0rd", "qwerty7", "router123",
                   "Summer2026!"):
        assert secret in blob, secret
    assert "admin⏎p4ss⏎" in blob  # telnet keystrokes, negotiation bytes stripped


def test_scan_reports_open_ports(attack):
    scan = next(f for f in attack["findings"] if f["id"] == "PCAP-010")
    assert "100 ports" in scan["title"]
    assert any(e.endswith("(open): 22, 80") for e in scan["evidence"])


def test_arp_spoof_names_both_macs(attack):
    arp = next(f for f in attack["findings"] if f["id"] == "PCAP-020")
    ev = " ".join(arp["evidence"])
    assert arp["severity"] == "critical"
    assert "66:66:66:66:66:66" in ev and "00:11:22:33:44:01" in ev


def test_beacon_interval(attack):
    b = next(f for f in attack["findings"] if f["id"] == "PCAP-040")
    assert "203.0.113.80:8443" in b["title"] and "~29.9s" in b["title"] or "~30.0s" in b["title"]
    assert b["severity"] == "high"  # public destination


def test_every_finding_has_a_wireshark_filter(attack):
    for f in attack["findings"]:
        assert f["wireshark"], f["title"]


def test_upload_threshold_is_configurable():
    assert "PCAP-060" not in ids(run(ATTACK, upload_mb=5))


# ---------------------------------------------------------------- formats

@pytest.mark.parametrize("variant", ["attack-nanosecond.pcap", "attack-bigendian.pcap",
                                     "attack-vlan.pcap"])
def test_format_variants_give_identical_findings(attack, variant):
    r = run(str(FIX / variant))
    assert r["packets"] == attack["packets"]
    assert sorted(ids(r)) == sorted(ids(attack)), variant


@pytest.mark.parametrize("variant", ["attack-linux-cooked.pcap", "attack-rawip.pcap"])
def test_ip_only_link_types(variant, attack):
    # no Ethernet header → no ARP and no MACs, everything IP-based still works
    r = run(str(FIX / variant))
    expected = set(ids(attack)) - {"PCAP-020"}
    assert expected <= set(ids(r)), titles(r)


def test_timestamps_nanosecond_match_microsecond(attack):
    r = run(str(FIX / "attack-nanosecond.pcap"))
    assert abs(r["start"] - attack["start"]) < 1e-5
    assert r["duration_s"] == attack["duration_s"]


def test_pcapng_reader():
    r = run(OFFICE)
    assert r["link_types"] == {"1": 88}
    assert r["duration_s"] > 500  # NTP every 64 s → real timestamps were read


def test_ipv6_scan_and_ftp():
    r = run(str(FIX / "ipv6-scan.pcap"))
    assert any(f["id"] == "PCAP-010" and "2001:db8::66" in f["title"] for f in r["findings"])
    assert r["layer3"].get("IPv6") == 80


def test_gateway_mac_takeover_is_arp_poisoning():
    r = run(str(FIX / "arp-mitm-gateway.pcap"))
    f = next(f for f in r["findings"] if f["id"] == "PCAP-022")
    assert f["severity"] == "critical"
    assert any("66:66:66:66:66:66 sent ARP packets as 10.0.0.1, 10.0.0.66" in e for e in f["evidence"])


def test_ipv6_documentation_lan_is_not_internet():
    assert run(str(FIX / "ipv6-documentation-lan.pcap"))["findings"] == []


def test_truncated_file_is_read_up_to_the_cut():
    r = run(str(FIX / "truncated.pcap"))
    assert 0 < r["packets"] < 100


def test_not_a_capture_exits_2():
    p = subprocess.run([sys.executable, str(SKILL / "scripts/pcap_analyze.py"),
                        str(FIX / "not-a-capture.pcap")], capture_output=True, text=True)
    assert p.returncode == 2 and "not a pcap" in p.stderr


# ---------------------------------------------------------------- parsers

def test_dns_compression_loop_is_safe():
    # a name pointer that points at itself must not hang or crash
    msg = bytes.fromhex("123401000001000000000000") + b"\xc0\x0c\x00\x01\x00\x01"
    r = pa.parse_dns(msg)
    assert r is None or isinstance(r["questions"], list)


def test_sni_parser_rejects_garbage():
    assert pa.parse_tls_sni(b"\x16\x03\x01" + bytes(60)) is None
    assert pa.parse_tls_sni(b"GET / HTTP/1.1\r\n") is None


def test_snmp_parser():
    pkt = bytes.fromhex("302902010104067075626c6963a01c0204000004d2020100020100300e300c06082b"
                        "060102010105000500")
    assert pa.parse_snmp_community(pkt) == ("v2c", "public")
    assert pa.parse_snmp_community(b"\x30\x03\x02\x01\x03") is None  # SNMPv3: no community


# ---------------------------------------------------------------- CLI

def test_cli_markdown_and_exit_codes():
    script = str(SKILL / "scripts/pcap_analyze.py")
    p = subprocess.run([sys.executable, script, ATTACK, "--fail-on", "critical"],
                       capture_output=True, text=True)
    assert p.returncode == 1
    assert "# Packet capture analysis" in p.stdout and "Verify in Wireshark" in p.stdout
    p = subprocess.run([sys.executable, script, OFFICE, "--fail-on", "low"],
                       capture_output=True, text=True)
    assert p.returncode == 0 and "no findings" in p.stdout


def test_speed():
    import time
    t = time.perf_counter()
    for _ in range(3):
        run(ATTACK)
    assert time.perf_counter() - t < 6
