#!/usr/bin/env python3
"""Package every skill in skills/ into dist/<name>.skill (a zip archive).

Run with --check to verify dist/ matches skills/ (compares file contents, not
zip bytes, so different zlib versions can't cause false failures).
"""

import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"
SKIP_DIRS = {"__pycache__", "evals", ".pytest_cache"}
SKIP_SUFFIX = {".pyc"}
FIXED_TIME = (2026, 1, 1, 0, 0, 0)


def skill_files(skill: Path) -> list[Path]:
    return sorted(p for p in skill.rglob("*")
                  if p.is_file()
                  and not (set(p.relative_to(skill).parts) & SKIP_DIRS)
                  and p.suffix not in SKIP_SUFFIX and p.name != ".DS_Store")


def expected(skill: Path) -> dict:
    return {f"{skill.name}/{f.relative_to(skill).as_posix()}": f.read_bytes()
            for f in skill_files(skill)}


def check(skill: Path) -> bool:
    out = DIST / f"{skill.name}.skill"
    if not out.exists():
        return False
    with zipfile.ZipFile(out) as z:
        actual = {n: z.read(n) for n in z.namelist()}
    return actual == expected(skill)


def build(skill: Path) -> Path:
    out = DIST / f"{skill.name}.skill"
    files = skill_files(skill)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for f in files:
            info = zipfile.ZipInfo(f"{skill.name}/{f.relative_to(skill).as_posix()}", FIXED_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = (0o755 if f.suffix == ".py" else 0o644) << 16
            z.writestr(info, f.read_bytes())
    return out


def main() -> None:
    skills = [s for s in sorted((ROOT / "skills").iterdir()) if (s / "SKILL.md").exists()]
    if "--check" in sys.argv:
        stale = [s.name for s in skills if not check(s)]
        if stale:
            sys.exit(f"dist/ is out of date for: {', '.join(stale)}. "
                     f"Run: python3 tools/build_skills.py")
        print("dist/ is up to date")
        return
    DIST.mkdir(exist_ok=True)
    for skill in sorted((ROOT / "skills").iterdir()):
        if (skill / "SKILL.md").exists():
            out = build(skill)
            print(f"built {out.relative_to(ROOT)} ({out.stat().st_size // 1024} KB)")


if __name__ == "__main__":
    main()
