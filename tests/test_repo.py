"""Repository-level checks: skill metadata, shared code, marketplace manifest."""

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKILLS = sorted(p for p in (ROOT / "skills").iterdir() if (p / "SKILL.md").exists())


def frontmatter(path: Path) -> dict:
    text = path.read_text()
    m = re.match(r"^---\n(.*?)\n---\n", text, re.S)
    assert m, f"{path}: missing YAML frontmatter"
    out = {}
    for line in m.group(1).splitlines():
        k, _, v = line.partition(":")
        out[k.strip()] = v.strip()
    return out


def test_all_skills_exist():
    assert {p.name for p in SKILLS} == {"network-config-auditor", "ccna-lab-builder",
                                        "pcap-analyzer", "phishing-email-analyzer"}


def test_skill_frontmatter():
    for skill in SKILLS:
        fm = frontmatter(skill / "SKILL.md")
        assert fm.get("name") == skill.name
        assert re.fullmatch(r"[a-z0-9-]{1,64}", fm["name"])
        desc = fm.get("description", "")
        assert 50 < len(desc) <= 1024, f"{skill.name}: description length {len(desc)}"
        assert "<" not in desc and ">" not in desc


def test_skill_md_size():
    for skill in SKILLS:
        assert len((skill / "SKILL.md").read_text().splitlines()) < 500


def test_referenced_files_exist():
    for skill in SKILLS:
        text = (skill / "SKILL.md").read_text()
        for ref in set(re.findall(r"`((?:scripts|references|examples)/[\w./-]+)`", text)):
            target = skill / ref.split()[0]
            assert target.exists(), f"{skill.name}: SKILL.md references missing {ref}"


def test_shared_parser_copies_identical():
    a = ROOT / "skills/network-config-auditor/scripts/ios_parser.py"
    b = ROOT / "skills/ccna-lab-builder/scripts/ios_parser.py"
    assert a.read_text() == b.read_text(), "ios_parser.py copies have drifted"


def test_marketplace_manifest():
    data = json.loads((ROOT / ".claude-plugin/marketplace.json").read_text())
    listed = {s for p in data["plugins"] for s in p["skills"]}
    for skill in SKILLS:
        assert f"./skills/{skill.name}" in listed
    for s in listed:
        assert (ROOT / s / "SKILL.md").exists()
