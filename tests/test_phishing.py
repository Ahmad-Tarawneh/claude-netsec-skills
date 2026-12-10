import json
import socket
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SKILL = ROOT / "skills" / "phishing-email-analyzer"
FIX = ROOT / "tests" / "fixtures" / "email"
sys.path.insert(0, str(SKILL / "scripts"))

import analyze_email as ae  # noqa: E402

LEGIT = sorted(FIX.glob("legit-*.eml"))
PHISH = sorted(FIX.glob("phish-*.eml"))


def ids(r):
    return {f["id"] for f in r.findings}


# ---------------------------------------------------------------- verdicts

@pytest.mark.parametrize("path", LEGIT, ids=lambda p: p.stem)
def test_legitimate_mail_is_not_flagged(path):
    r = ae.analyze(str(path))
    assert r.verdict == "No strong signs of phishing", (r.score, [f["title"] for f in r.findings])
    assert not any(f["severity"] in ("critical", "high") for f in r.findings)


@pytest.mark.parametrize("path", PHISH, ids=lambda p: p.stem)
def test_phishing_is_flagged(path):
    r = ae.analyze(str(path))
    assert r.verdict == "Likely phishing", (r.score, [f["title"] for f in r.findings])


def test_enough_fixtures():
    assert len(LEGIT) >= 12 and len(PHISH) >= 8


# ---------------------------------------------------------------- specific tricks

def get(name):
    return ae.analyze(str(FIX / name))


def test_paypal_credential_phish_details():
    r = get("phish-paypal-credential.eml")
    assert {"EML-003", "EML-013", "EML-016", "EML-020", "EML-023", "EML-030", "EML-040"} <= ids(r)
    mismatch = next(f for f in r.findings if f["id"] == "EML-020")
    assert "shows: www.paypal.com" in mismatch["evidence"][0]
    assert "account-verify-login[.]xyz" in mismatch["evidence"][1]


def test_ceo_fraud():
    r = get("phish-ceo-fraud.eml")
    assert {"EML-010", "EML-014", "EML-042"} <= ids(r)
    assert r.positives == []  # a valid Gmail signature is not reassurance


def test_lookalike_of_recipients_own_domain():
    r = get("phish-lookalike-own-domain.eml")
    f = next(f for f in r.findings if f["id"] == "EML-017")
    assert f["severity"] == "critical" and "gulfstar-tradlng.ae vs gulfstar-trading.ae" in f["evidence"][0]


def test_attachments():
    r = get("phish-malware-attachments.eml")
    assert {"EML-050", "EML-052", "EML-054"} <= ids(r)
    zipf = next(f for f in r.findings if f["id"] == "EML-054")
    assert zipf["severity"] == "high"  # archive + password in body
    exe = next(a for a in r.attachments if a["name"].endswith(".exe"))
    assert exe["detected"] == "Windows executable" and len(exe["sha256"]) == 64


def test_arabic_phish():
    r = get("phish-arabic-bank.eml")
    assert {"EML-003", "EML-016", "EML-022", "EML-040", "EML-043"} <= ids(r)
    cues = next(f for f in r.findings if f["id"] == "EML-040")
    assert "threat" in cues["title"] and "urgency" in cues["title"]


def test_idn_and_html_attachment():
    r = get("phish-idn-html-attachment.eml")
    assert {"EML-015", "EML-016", "EML-053"} <= ids(r)


def test_qr_lure():
    assert "EML-044" in ids(get("phish-qr-mfa.eml"))


def test_ai_prompt_injection():
    r = get("phish-ai-injection.eml")
    f = next(f for f in r.findings if f["id"] == "EML-046")
    assert "hidden" in f["detail"]


def test_google_docs_share_reply_to_is_low():
    r = get("legit-google-shared-doc.eml")
    rt = [f for f in r.findings if f["id"] == "EML-010"]
    assert rt and rt[0]["severity"] == "low"


def test_known_brand_auth_is_reassuring():
    r = get("legit-bank-statement.eml")
    assert r.positives and "emiratesnbd.com" in r.positives[0]


def test_headers_only():
    r = ae.analyze(str(FIX / "headers-only.txt"))
    assert r.headers_only and r.verdict == "Likely phishing"
    assert "EML-003" in ids(r)


# ---------------------------------------------------------------- domain logic

@pytest.mark.parametrize("host,brand", [
    ("paypa1-security.com", "paypal"), ("paypal.com.verify-login.xyz", "paypal"),
    ("xn--pple-43d.com", "apple"), ("arnazon.com", "amazon"), ("rnicrosoft.com", "microsoft"),
    ("login.rnicrosoftonline.com", "microsoft"), ("emiratesnbd-ae.com", "emiratesnbd"),
    ("salik-pay.com", "salik"), ("aramex-delivery.info", "aramex"), ("iiinkedin.com", "linkedin"),
    ("gmai1.com", "gmail"), ("dhl-parcel.top", "dhl")])
def test_lookalikes_detected(host, brand):
    assert brand in [b for b, _ in ae.brand_hits(host)]


@pytest.mark.parametrize("host", [
    "paypal.com", "www.linkedin.com", "emiratesnbd.com", "outlook.office365.com", "mail.google.com",
    "apply.com", "emirates247.com", "noon.com", "mail.ajman.ac.ae", "dewa.gov.ae", "github.com",
    "click.e.emiratesnbd.com", "track.noon.com", "wikipedia.org", "bbc.co.uk", "gmail.com"])
def test_real_domains_not_flagged(host):
    assert ae.brand_hits(host) == []


def test_registrable_domain():
    assert ae.registrable("a.b.example.co.ae") == "example.co.ae"
    assert ae.registrable("www.bbc.co.uk") == "bbc.co.uk"
    assert ae.registrable("mail.google.com") == "google.com"


def test_mixed_script_and_latinize():
    assert ae.mixed_script_words("Oᥙtlοok Legal") == ["Oᥙtlοok"]
    assert ae.latinize("Oᥙtlοok") == "Outlook"
    assert ae.mixed_script_words("بنك الإمارات") == []  # pure Arabic is fine
    assert ae.mixed_script_words("Café Société") == []   # accented Latin is fine


def test_defang():
    assert ae.defang("https://evil.example/x") == "hxxps://evil[.]example/x"
    assert ae.defang("a@b.com") == "a[@]b[.]com"


# ---------------------------------------------------------------- safety / CLI

def test_never_touches_the_network(monkeypatch):
    def boom(*a, **k):
        raise AssertionError("network access attempted")
    monkeypatch.setattr(socket, "socket", boom)
    monkeypatch.setattr(socket, "create_connection", boom)
    monkeypatch.setattr(socket, "getaddrinfo", boom)
    for p in LEGIT + PHISH:
        ae.analyze(str(p))


def test_msg_and_garbage_rejected():
    script = str(SKILL / "scripts/analyze_email.py")
    for name, needle in (("outlook.msg", "Outlook .msg"), ("not-an-email.txt", "no email headers")):
        p = subprocess.run([sys.executable, script, str(FIX / name)], capture_output=True, text=True)
        assert p.returncode == 2 and needle in p.stderr


def test_cli_json_and_markdown():
    script = str(SKILL / "scripts/analyze_email.py")
    p = subprocess.run([sys.executable, script, str(FIX / "phish-paypal-credential.eml"), "--format",
                        "json", "--fail-on", "high"], capture_output=True, text=True)
    assert p.returncode == 1
    d = json.loads(p.stdout)
    assert d["verdict"] == "Likely phishing" and d["from"].startswith("PayPal Security")
    p = subprocess.run([sys.executable, script, str(FIX / "legit-newsletter.eml")],
                       capture_output=True, text=True)
    assert p.returncode == 0 and "No strong signs" in p.stdout


def test_examples_folder_matches_fixtures():
    for ex in (SKILL / "examples").glob("*.eml"):
        assert ex.read_bytes() == (FIX / ex.name).read_bytes()
