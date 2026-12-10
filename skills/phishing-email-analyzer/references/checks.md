# Checks, scoring and known false positives

## Scoring
Each finding adds points: critical 45 · high 25 · medium 10 · low 3 · info 0.
- **+15** when the email both **impersonates** someone (EML-012/013/015/016/017/018/023) and **pushes an action** (link mismatch, redirect, form, pressure language, BEC wording, QR, callback number, risky attachment). That combination is the core of phishing.
- **−15** only when the message is authenticated **and** comes from a known brand's real domain (e.g. `emiratesnbd.com`, `github.com`) with no impersonation finding. Authentication for an unknown domain earns nothing: hacked mailboxes and attacker-owned domains pass SPF/DKIM too.

Verdict: any critical finding or score ≥50 → **Likely phishing**; 20-49 → **Suspicious**; below 20 → **No strong signs of phishing**.

## Checks

| ID | Sev. | What | False positives to consider |
|---|---|---|---|
| EML-001 | high/med | SPF fail / softfail | Forwarded mail, mailing lists |
| EML-002 | med | DKIM fail / permerror | Mailing lists that modify messages |
| EML-003 | high | DMARC fail | Rare for legitimate mail |
| EML-004 | info | No Authentication-Results header | Partial headers pasted, internal mail |
| EML-005 | low | Nothing passed (spf/dkim/dmarc none) | Small or old mail servers |
| EML-010 | high (free-mail) / med / low (DMARC pass) | Reply-To on a different domain | Newsletters with a support Reply-To, Google Docs shares (reply to the person) |
| EML-011 | low | Return-Path domain ≠ From (when DMARC didn't pass) | Mailing services (bounces.*) |
| EML-012 | high | Display name contains a different email address or domain | – |
| EML-013 | high | Display name claims a brand, address isn't the brand's (also catches `lRS`, `Oᥙtlοok`) | Resellers, partners writing "on behalf of" |
| EML-014 | med | Free-mail sender with an official title (CEO, HR, IT Support…) | Small businesses that really use Gmail |
| EML-015 | high | IDN / punycode domain (`xn--`) | Legit non-Latin domains (Arabic `.امارات`): judge by context |
| EML-016 | high | Sender/Reply-To domain imitates a brand | – |
| EML-017 | critical | Sender domain imitates the **recipient's own** domain | Sister companies with similar names |
| EML-018 | high | Display name mixes alphabets inside a word | – |
| EML-019 | med | Subject mentions a brand but the sender is a personal free-mail account | – |
| EML-020 | high | Link text shows one domain, goes to another | Email click-tracking on the brand's own subdomain is already excluded |
| EML-021 | high | Link to a raw IP address | – |
| EML-022 | med | URL shortener | Social media posts |
| EML-023 | high | Link domain imitates a brand | – |
| EML-024 | med | Link to free hosting / form builders (web.app, pages.dev, forms.gle, …) | Small orgs hosting real forms there |
| EML-025 | high | `javascript:` / `data:` links, `user@host` trick | – |
| EML-026 | low | Abused TLD (.top, .xyz, …) | Legit small sites |
| EML-027 | med | Link through a trusted site's redirector (Bing `/ck/a`, Google `/url`, LinkedIn, Facebook `l.php`…) | Legit tracking via those redirectors is rare in direct mail |
| EML-030 | high | HTML form with a password field inside the email | – |
| EML-031 | med | Any form inside the email | Surveys from known senders |
| EML-032 | med | `<script>` in the HTML | – |
| EML-033 | med | Meta-refresh redirect | – |
| EML-040 | med (2 types) / high (3+) | Pressure language from ≥2 of: urgency, credentials, payment, threat, reward | Sales emails ("ends today" + "offer") |
| EML-041 | low | One pressure type | Common in legit mail; supporting signal only |
| EML-042 | high/med | Business-email-compromise wording (secrecy, gift cards, changed bank details) | – |
| EML-043 | low | Generic greeting ("Dear Customer", "عزيزي العميل", "Cher client") | Some legit bulk mail |
| EML-044 | med | QR-code lure + image | Event tickets, payments with QR |
| EML-045 | high | Fake invoice + phone number from free-mail/brand-impersonating sender (callback phishing) | – |
| EML-050 | critical | Double extension (`invoice.pdf.exe`) | – |
| EML-051 | critical | Executable/script attachment | IT departments sending tools (should be rare) |
| EML-052 | high | Macro-enabled Office file | Some finance spreadsheets |
| EML-053 | high | HTML/SVG attachment | Some e-ticket/receipt systems |
| EML-054 | high (password given) / med | Archive attachment | Legit file transfers |
| EML-055 | critical | Content is a Windows executable whatever the name says | – |
| EML-056 | high | PDF with JavaScript / auto-actions / embedded files | Some interactive forms |

## Validation (December 2026)
- **20 crafted messages** (12 legitimate incl. hard cases: Microsoft sign-in alert, password reset, "URGENT" university deadline, last-chance sale, Google Docs share with a different Reply-To, Arabic bill; 8 phishing incl. Arabic bank phish, CEO fraud, look-alike of the recipient's domain, QR/MFA, IDN + HTML attachment, malware attachments, PayPal credential form, hidden AI-assistant instructions): **20/20 correct**.
- **300 real emails from the phishing_pot honeypot corpus** (rf-peixoto/phishing_pot, real phishing *and* spam, many languages): **0 crashes, 70 % flagged** (28 % "Likely phishing", 42 % "Suspicious"). Most unflagged messages are marketing spam, casino and "win a voucher" scams without impersonation or credential requests, which this tool doesn't target.
- A large legitimate-mail corpus wasn't available in the test environment, so the real-world false-positive rate isn't measured beyond the hard cases above. Treat "Suspicious" as "verify", not "malicious".

## Brand list
`BRANDS` in `scripts/analyze_email.py` maps brand keywords to their real
domains: global tech, shipping, payment and crypto brands, European and
Latin American banks and post offices, and UAE/GCC/Jordan banks (Emirates NBD,
ADCB, FAB, Mashreq, RAKBANK, ADIB, DIB, CBD, Arab Bank, Al Rajhi), telecoms
(e&/Etisalat, du, Zain, stc pay) and government services (UAE PASS, Dubai
Police, Salik, DEWA, RTA, TAMM, MOHRE, ICP, Emirates Post). Add a brand by
adding one line: `"keyword": ("realdomain.com", ...)`. Short or common-word
brands also go in `AMBIGUOUS_BRANDS`, so they're only matched as whole words.
