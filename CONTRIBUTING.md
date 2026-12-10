# Contributing

Thanks for helping. Network engineers and students are the best testers for this repo.

## Easy ways to help
- **Report a false positive or a missed issue.** Open an issue with a *redacted* config snippet. Run `audit.py your.cfg --redact-only` first, and don't post real secrets or public IPs.
- **Add a fault** to `skills/ccna-lab-builder/references/fault-catalog.md`.
- **Add a vendor checklist** to `skills/network-config-auditor/references/other-platforms.md`.
- **Share a lab** you generated: put it under `skills/ccna-lab-builder/examples/<name>/` with configs that pass `lab_validator.py`.

## Adding an automated check
1. Add the check to `audit.py` (or `lab_validator.py`) with a new, unique ID.
2. Document it in the matching table in `references/`.
3. Add a test in `tests/` that shows it firing on a bad config **and not firing** on a correct one. False positives cost user trust faster than missed findings.
4. Run `python3 -m pytest -q`.

## Ground rules
- Python standard library only. Users should never need `pip install`.
- Python 3.10+ compatible.
- `scripts/ios_parser.py` exists in both skills, because each skill must be self-contained. Edit one copy and copy it to the other. A test checks they match.
- Keep `SKILL.md` under 500 lines. Put detail in `references/`.
- After changing a skill, rebuild the packages: `python3 tools/build_skills.py`.
- Test captures and emails are generated, not hand-edited: `pip install scapy` (dev only), then
  `python3 tools/make_pcap_fixtures.py` and `python3 tools/make_email_fixtures.py`.
- Never commit real captures or real emails from other people. Use the generators, or
  anonymise thoroughly.
- **Adding a phishing brand** is a one-line PR: add `"keyword": ("realdomain.com",)` to `BRANDS`
  in `analyze_email.py`, plus a look-alike case in `tests/test_phishing.py`.
