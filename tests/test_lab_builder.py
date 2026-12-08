import ipaddress
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SKILL = ROOT / "skills" / "ccna-lab-builder"
sys.path.insert(0, str(SKILL / "scripts"))

import lab_validator as lv  # noqa: E402
import subnet_planner as sp  # noqa: E402


# ---------------------------------------------------------------- planner

def test_vlsm_classic_example():
    plan = sp.plan("192.168.1.0/24", [("Sales", 50), ("IT", 20), ("Guest", 10)], links=2)
    got = {s.name: s.network for s in plan}
    assert got == {"Sales": "192.168.1.0/26", "IT": "192.168.1.64/27",
                   "Guest": "192.168.1.96/28", "Link-1": "192.168.1.112/30",
                   "Link-2": "192.168.1.116/30"}
    sales = plan[0]
    assert sales.wildcard == "0.0.0.63" and sales.gateway == "192.168.1.1"


def test_gateway_counts_toward_hosts():
    # 62 hosts + gateway = 63 > 62 usable in a /26, so it must become a /25
    plan = sp.plan("10.0.0.0/24", [("A", 62)])
    assert plan[0].prefix == 25


def test_no_overlap_and_alignment_random():
    import random
    rnd = random.Random(7)
    for _ in range(200):
        segs = [(f"S{i}", rnd.randint(1, 120)) for i in range(rnd.randint(1, 6))]
        try:
            plan = sp.plan("10.10.0.0/22", segs, links=rnd.randint(0, 4))
        except ValueError:
            continue
        nets = [ipaddress.IPv4Network(s.network) for s in plan]
        for i, a in enumerate(nets):
            assert a.subnet_of(ipaddress.IPv4Network("10.10.0.0/22"))
            for b in nets[i + 1:]:
                assert not a.overlaps(b)
        for s in plan:
            if s.kind == "lan":
                assert s.hosts_available >= s.hosts_needed


def test_does_not_fit():
    with pytest.raises(ValueError):
        sp.plan("192.168.1.0/26", [("A", 60), ("B", 10)])


def test_p2p31_and_vlans_and_growth():
    plan = sp.plan("10.0.0.0/24", [("A", 10), ("B", 10)], links=1, p2p31=True,
                   vlan_start=100, growth=50)
    link = next(s for s in plan if s.kind == "link")
    assert link.prefix == 31
    assert {s.vlan for s in plan if s.kind == "lan"} == {100, 110}
    assert all(s.hosts_available >= 15 for s in plan if s.kind == "lan")


def test_planner_cli():
    p = subprocess.run([sys.executable, str(SKILL / "scripts/subnet_planner.py"),
                        "192.168.0.0/24", "X:30", "--json"], capture_output=True, text=True)
    assert p.returncode == 0 and '"192.168.0.0/26"' in p.stdout


# ---------------------------------------------------------------- validator

def test_example_lab_passes():
    devs = lv.load([str(SKILL / "examples/two-site-ospf")])
    assert sorted(d.name for d in devs) == ["R1", "R2", "SW1"]
    issues = lv.validate(devs)
    assert [i for i in issues if i.level in ("ERROR", "WARN")] == []


def test_broken_lab_finds_all_six():
    issues = lv.validate(lv.load([str(SKILL / "examples/two-site-ospf-broken")]))
    errs = {i.id for i in issues if i.level == "ERROR"}
    assert errs == {"LAB-003", "LAB-010", "LAB-030", "LAB-051", "LAB-062", "LAB-066"}


def dev(text, name="X"):
    return lv.parse_device(text, f"{name}.txt")


def test_duplicate_ip_and_network_address():
    a = dev("hostname A\ninterface g0/0\n ip address 10.0.0.1 255.255.255.0\n")
    b = dev("hostname B\ninterface g0/0\n ip address 10.0.0.1 255.255.255.0\n"
            "interface g0/1\n ip address 10.1.0.0 255.255.255.0\n")
    ids = {i.id for i in lv.validate([a, b])}
    assert {"LAB-001", "LAB-004"} <= ids


def test_passive_interface_facing_neighbour():
    a = dev("hostname A\ninterface g0/1\n ip address 10.0.0.1 255.255.255.252\n"
            "router ospf 1\n network 10.0.0.0 0.0.0.3 area 0\n passive-interface g0/1\n")
    b = dev("hostname B\ninterface g0/1\n ip address 10.0.0.2 255.255.255.252\n"
            "router ospf 1\n network 10.0.0.0 0.0.0.3 area 0\n")
    assert "LAB-011" in {i.id for i in lv.validate([a, b])}


def test_passive_default_with_exception_is_fine():
    a = dev("hostname A\ninterface g0/1\n ip address 10.0.0.1 255.255.255.252\n"
            "router ospf 1\n network 10.0.0.0 0.0.0.3 area 0\n passive-interface default\n"
            " no passive-interface g0/1\n")
    b = dev("hostname B\ninterface g0/1\n ip address 10.0.0.2 255.255.255.252\n"
            "router ospf 1\n network 10.0.0.0 0.0.0.3 area 0\n")
    assert "LAB-011" not in {i.id for i in lv.validate([a, b])}


def test_wrong_wildcard_statement():
    a = dev("hostname A\ninterface g0/0\n ip address 192.168.1.1 255.255.255.0\n"
            "router ospf 1\n network 192.168.2.0 0.0.0.255 area 0\n")
    ids = {i.id for i in lv.validate([a])}
    assert "LAB-015" in ids and "LAB-016" in ids


def test_static_route_next_hop():
    a = dev("hostname A\ninterface g0/0\n ip address 10.0.0.1 255.255.255.252\n"
            "ip route 0.0.0.0 0.0.0.0 10.0.0.9\nip route 1.0.0.0 255.0.0.0 10.0.0.1\n")
    ids = [i.id for i in lv.validate([a])]
    assert "LAB-020" in ids and "LAB-021" in ids


def test_eigrp_as_mismatch():
    a = dev("hostname A\ninterface g0/1\n ip address 10.0.0.1 255.255.255.252\n"
            "router eigrp 10\n network 10.0.0.0\n")
    b = dev("hostname B\ninterface g0/1\n ip address 10.0.0.2 255.255.255.252\n"
            "router eigrp 20\n network 10.0.0.0 0.0.0.3\n")
    assert "LAB-013" in {i.id for i in lv.validate([a, b])}


def test_router_on_a_stick_parent_down_in_script():
    r = dev("enable\nconf t\nhostname R\ninterface g0/0.10\nencapsulation dot1Q 10\n"
            "ip address 192.168.10.1 255.255.255.0\nexit\nend\n")
    assert "LAB-042" in {i.id for i in lv.validate([r])}


def test_router_interface_without_no_shutdown_in_script():
    r = dev("conf t\nhostname R\ninterface g0/1\nip address 10.0.0.1 255.255.255.0\nexit\n"
            "interface g0/0\nip address 10.1.0.1 255.255.255.0\nno shutdown\nexit\n")
    issues = [i for i in lv.validate([r]) if i.id == "LAB-041"]
    assert len(issues) == 1 and "g0/1" in issues[0].message


def test_multi_device_markdown_split(tmp_path):
    md = tmp_path / "lab.md"
    md.write_text("# My lab\n\n```\nhostname R1\ninterface g0/0\n ip address 10.0.0.1 "
                  "255.255.255.252\n```\n\n## R2\n```\nhostname R2\ninterface g0/0\n "
                  "ip address 10.0.0.2 255.255.255.0\n```\n")
    devs = lv.load([str(md)])
    assert [d.name for d in devs] == ["R1", "R2"]
    assert "LAB-003" in {i.id for i in lv.validate(devs)}


def test_validator_cli_exit_codes():
    script = str(SKILL / "scripts/lab_validator.py")
    ok = subprocess.run([sys.executable, script, str(SKILL / "examples/two-site-ospf")],
                        capture_output=True, text=True)
    bad = subprocess.run([sys.executable, script,
                          str(SKILL / "examples/two-site-ospf-broken")],
                         capture_output=True, text=True)
    assert ok.returncode == 0 and "PASS" in ok.stdout
    assert bad.returncode == 1 and "FAIL" in bad.stdout
