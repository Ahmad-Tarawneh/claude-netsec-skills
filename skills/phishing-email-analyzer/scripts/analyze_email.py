#!/usr/bin/env python3
"""analyze_email: offline phishing triage for a saved email (.eml) or raw headers.

Never opens links or attachments. It reads the message and reports:

  * authentication: SPF / DKIM / DMARC results and alignment with From
  * sender tricks: Reply-To hijack, display-name impersonation, free-mail
    "executives", look-alike and IDN/punycode domains (including look-alikes of
    the recipient's own domain), with a brand list that covers global brands and
    UAE / Jordan / GCC banks, telecoms and government services
  * links: text-vs-target mismatch, IP-address links, shorteners, free hosting,
    brand names in unrelated domains, abused TLDs, obfuscated URLs
  * content: HTML forms asking for passwords, scripts, urgency / credential /
    payment / threat cues in English and Arabic, generic greetings, QR-code lures
  * attachments: executables, double extensions, macro documents, HTML/SVG
    phishing pages, archives, PDFs with JavaScript, file-type mismatches
  * a verdict with score, the reasons, and defanged IOCs to block or report

Usage
  python analyze_email.py message.eml [--format md|json] [--fail-on high]
  python analyze_email.py headers.txt          # raw headers pasted into a file

Exit codes: 0 ok · 1 findings at/above --fail-on · 2 unreadable input.
Standard library only, Python 3.10+.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import re
import sys
import unicodedata
from dataclasses import asdict, dataclass, field
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.header import decode_header, make_header
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urlsplit

SEVERITIES = ["critical", "high", "medium", "low", "info"]
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
SEV_ICON = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵", "info": "⚪"}
SEV_POINTS = {"critical": 45, "high": 25, "medium": 10, "low": 3, "info": 0}

# --------------------------------------------------------------------------- #
# Reference data
# --------------------------------------------------------------------------- #

# brand keyword -> legitimate registrable domains
BRANDS: dict[str, tuple[str, ...]] = {
    "paypal": ("paypal.com", "paypal.me"),
    "microsoft": ("microsoft.com", "office.com", "live.com", "outlook.com", "microsoftonline.com",
                  "office365.com", "sharepoint.com", "onmicrosoft.com", "msft.net", "azure.com"),
    "office365": ("microsoft.com", "office.com", "office365.com", "microsoftonline.com"),
    "outlook": ("outlook.com", "microsoft.com", "live.com", "office.com"),
    "onedrive": ("microsoft.com", "live.com", "onedrive.com", "sharepoint.com"),
    "apple": ("apple.com", "icloud.com", "me.com"),
    "icloud": ("apple.com", "icloud.com"),
    "google": ("google.com", "gmail.com", "googlemail.com", "youtube.com", "goo.gl", "g.co",
               "googleusercontent.com", "google.ae", "google.jo"),
    "gmail": ("gmail.com", "google.com"),
    "amazon": ("amazon.com", "amazon.ae", "amazon.sa", "amazon.co.uk", "amazonaws.com", "amzn.to",
               "a2z.com"),
    "netflix": ("netflix.com",), "facebook": ("facebook.com", "fb.com", "facebookmail.com", "meta.com"),
    "instagram": ("instagram.com", "facebookmail.com"), "whatsapp": ("whatsapp.com", "whatsapp.net"),
    "linkedin": ("linkedin.com", "lnkd.in"), "dhl": ("dhl.com", "dhl.ae", "dhl.de"),
    "fedex": ("fedex.com",), "ups": ("ups.com",), "usps": ("usps.com",),
    "docusign": ("docusign.com", "docusign.net"), "dropbox": ("dropbox.com",),
    "adobe": ("adobe.com",), "coinbase": ("coinbase.com",), "binance": ("binance.com",),
    "chase": ("chase.com",), "wellsfargo": ("wellsfargo.com",), "hsbc": ("hsbc.com", "hsbc.ae"),
    "americanexpress": ("americanexpress.com", "aexp.com"), "visa": ("visa.com",),
    "mastercard": ("mastercard.com",), "spotify": ("spotify.com",), "steam": ("steampowered.com",
                                                                            "steamcommunity.com"),
    # UAE / GCC / Jordan
    "emiratesnbd": ("emiratesnbd.com", "emiratesnbd.ae"), "adcb": ("adcb.com",),
    "bankfab": ("bankfab.com",), "mashreq": ("mashreq.com", "mashreqbank.com"),
    "rakbank": ("rakbank.ae",), "adib": ("adib.ae",), "dib": ("dib.ae",), "cbd": ("cbd.ae",),
    "etisalat": ("etisalat.ae", "eand.com", "etisalat.com"), "eand": ("eand.com", "etisalat.ae"),
    "aramex": ("aramex.com",), "emiratespost": ("emiratespost.ae", "epg.gov.ae"),
    "dubaipolice": ("dubaipolice.gov.ae",), "uaepass": ("uaepass.ae",),
    "salik": ("salik.ae", "salik.gov.ae"), "dewa": ("dewa.gov.ae",), "rta": ("rta.ae",),
    "tamm": ("tamm.abudhabi",), "mohre": ("mohre.gov.ae",), "icp": ("icp.gov.ae",),
    "emirates": ("emirates.com",), "flydubai": ("flydubai.com",), "etihad": ("etihad.com",),
    "noon": ("noon.com",), "careem": ("careem.com",), "talabat": ("talabat.com",),
    "arabbank": ("arabbank.com", "arabbank.jo"), "zain": ("zain.com", "jo.zain.com"),
    "stcpay": ("stcpay.com.sa",), "alrajhi": ("alrajhibank.com.sa",),
    # crypto
    "ledger": ("ledger.com",), "trezor": ("trezor.io",), "metamask": ("metamask.io",),
    "trustwallet": ("trustwallet.com",), "kraken": ("kraken.com",), "opensea": ("opensea.io",),
    "phantom": ("phantom.app",), "uniswap": ("uniswap.org",), "blockchain": ("blockchain.com",),
    # services
    "wetransfer": ("wetransfer.com",), "zoom": ("zoom.us", "zoom.com"), "ebay": ("ebay.com",),
    "walmart": ("walmart.com",), "booking": ("booking.com",), "airbnb": ("airbnb.com",),
    "norton": ("norton.com", "nortonlifelock.com"), "mcafee": ("mcafee.com",),
    "geeksquad": ("geeksquad.com", "bestbuy.com"), "disney": ("disneyplus.com", "disney.com"),
    "verizon": ("verizon.com",), "xfinity": ("xfinity.com", "comcast.net"), "att": ("att.com",),
    "tmobile": ("t-mobile.com",), "irs": ("irs.gov",), "hmrc": ("gov.uk",), "telegram": ("telegram.org",),
    "tiktok": ("tiktok.com",), "shopify": ("shopify.com",), "intuit": ("intuit.com",),
    "quickbooks": ("intuit.com", "quickbooks.com"), "mailchimp": ("mailchimp.com",),
    # Europe / Latin America banks, post and government
    "bradesco": ("bradesco.com.br",), "livelo": ("livelo.com.br",), "itau": ("itau.com.br",),
    "nubank": ("nubank.com.br",), "santander": ("santander.com", "santander.com.br",
                                               "santander.es", "santander.co.uk"),
    "bbva": ("bbva.com", "bbva.es"), "caixa": ("caixa.gov.br", "caixabank.es"),
    "mercadolivre": ("mercadolivre.com.br",), "mercadopago": ("mercadopago.com",),
    "correios": ("correios.com.br",), "correos": ("correos.es",), "laposte": ("laposte.fr",
                                                                              "laposte.net"),
    "colissimo": ("colissimo.fr", "laposte.fr"), "chronopost": ("chronopost.fr",),
    "ameli": ("ameli.fr",), "impots": ("impots.gouv.fr",), "sparkasse": ("sparkasse.de",),
    "postbank": ("postbank.de",), "commerzbank": ("commerzbank.de",), "dkb": ("dkb.de",),
    "rabobank": ("rabobank.nl", "rabobank.com"), "abnamro": ("abnamro.nl", "abnamro.com"),
    "postnl": ("postnl.nl",), "creditagricole": ("credit-agricole.fr",),
    "tfbank": ("tfbank.de", "tfbank.se"), "revolut": ("revolut.com",), "wise": ("wise.com",),
    "venmo": ("venmo.com",), "cashapp": ("cash.app", "squareup.com"), "zelle": ("zellepay.com",),
    "tether": ("tether.to",), "openai": ("openai.com", "chatgpt.com"), "libertymutual": (
        "libertymutual.com",), "geico": ("geico.com",), "statefarm": ("statefarm.com",),
    "allstate": ("allstate.com",), "kaufland": ("kaufland.de",), "bahn": ("bahn.de",),
    "ringcentral": ("ringcentral.com",), "proton": ("proton.me", "protonmail.com"),
}
PRETTY = {"paypal": "PayPal", "emiratesnbd": "Emirates NBD", "adcb": "ADCB", "bankfab": "FAB",
          "rakbank": "RAKBANK", "adib": "ADIB", "dib": "DIB", "cbd": "CBD", "eand": "e&",
          "emiratespost": "Emirates Post", "dubaipolice": "Dubai Police", "uaepass": "UAE PASS",
          "dewa": "DEWA", "rta": "RTA", "tamm": "TAMM", "mohre": "MOHRE", "icp": "ICP",
          "flydubai": "flydubai", "arabbank": "Arab Bank", "stcpay": "stc pay", "alrajhi": "Al Rajhi",
          "dhl": "DHL", "ups": "UPS", "usps": "USPS", "hsbc": "HSBC", "linkedin": "LinkedIn",
          "whatsapp": "WhatsApp", "icloud": "iCloud", "onedrive": "OneDrive", "docusign": "DocuSign",
          "americanexpress": "American Express", "wellsfargo": "Wells Fargo", "office365": "Office 365",
          "metamask": "MetaMask", "trustwallet": "Trust Wallet", "opensea": "OpenSea",
          "wetransfer": "WeTransfer", "ebay": "eBay", "geeksquad": "Geek Squad", "att": "AT&T",
          "tmobile": "T-Mobile", "irs": "IRS", "hmrc": "HMRC", "tiktok": "TikTok",
          "quickbooks": "QuickBooks", "bbva": "BBVA", "mercadolivre": "Mercado Livre",
          "mercadopago": "Mercado Pago", "laposte": "La Poste", "ameli": "Ameli", "dkb": "DKB",
          "abnamro": "ABN AMRO", "postnl": "PostNL", "creditagricole": "Crédit Agricole",
          "tfbank": "TF Bank", "cashapp": "Cash App", "openai": "OpenAI",
          "libertymutual": "Liberty Mutual", "geico": "GEICO", "statefarm": "State Farm",
          "ringcentral": "RingCentral", "youtube": "YouTube"}


def pretty(brand: str) -> str:
    return PRETTY.get(brand, brand.title())


ALL_LEGIT = {d for ds in BRANDS.values() for d in ds}
COMMON_WORDS = {"www", "mail", "email", "webmail", "smtp", "mx", "login", "secure", "account",
                "accounts", "support", "help", "app", "apps", "api", "cdn", "static", "img",
                "news", "info", "my", "portal", "online", "service", "services", "go", "link",
                "click", "track", "em", "e", "m", "web", "pay", "shop", "store", "home"}
# words that are brands but also common words: never substring-matched
AMBIGUOUS_BRANDS = {"apple", "visa", "chase", "steam", "noon", "emirates", "ups", "dib", "cbd",
                    "rta", "icp", "tamm", "zain", "adobe", "amazon", "ledger", "phantom", "zoom",
                    "booking", "att", "irs", "wise", "caixa", "blockchain", "disney", "dkb",
                    "ing", "hmrc", "telegram", "norton"}
# Trusted sites whose redirect endpoints are abused to hide the real destination
REDIRECTORS = [re.compile(p, re.I) for p in (
    r"^https?://(www\.)?bing\.com/ck/a", r"^https?://(www\.)?google\.[a-z.]+/url\?",
    r"^https?://(www\.)?google\.[a-z.]+/amp/", r"^https?://(www\.)?youtube\.com/redirect",
    r"^https?://l[m]?\.facebook\.com/l\.php", r"^https?://(www\.)?linkedin\.com/(redir|slink)",
    r"^https?://duckduckgo\.com/l/", r"^https?://[\w.-]*doubleclick\.net/.*(adurl|ds_dest_url)=",
    r"^https?://href\.li/", r"^https?://[\w.-]*\.app\.link/", r"^https?://(www\.)?baidu\.com/link",
    r"^https?://[\w.]*yandex\.[a-z]+/redirect", r"^https?://(www\.)?translate\.goog",
    r"^https?://[\w-]+\.translate\.goog")]
FREE_MAIL = {"gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "yahoo.com",
             "ymail.com", "icloud.com", "me.com", "aol.com", "proton.me", "protonmail.com",
             "gmx.com", "gmx.net", "mail.com", "yandex.com", "yandex.ru", "mail.ru", "zoho.com",
             "tutanota.com", "hotmail.co.uk", "yahoo.co.uk", "outlook.sa", "msn.com"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly",
              "rb.gy", "shorturl.at", "rebrand.ly", "t.ly", "tiny.cc", "s.id", "lnkd.in",
              "bl.ink", "short.io", "qrco.de", "v.gd", "urlz.fr", "shorturl.asia"}
FREE_HOSTING = ("firebaseapp.com", "web.app", "pages.dev", "workers.dev", "ngrok.io", "ngrok-free.app",
                "ngrok.app", "000webhostapp.com", "weebly.com", "wixsite.com", "glitch.me",
                "netlify.app", "vercel.app", "github.io", "r2.dev", "blogspot.com", "duckdns.org",
                "ipfs.io", "dweb.link", "herokuapp.com", "repl.co", "replit.app", "onrender.com",
                "azurewebsites.net", "appspot.com", "web.core.windows.net", "trycloudflare.com",
                "sites.google.com", "forms.gle", "jotform.com", "typeform.com", "formstack.com",
                "square.site", "godaddysites.com", "mystrikingly.com", "framer.website",
                "webflow.io", "notion.site", "canva.site", "linktr.ee", "telegra.ph",
                "storage.googleapis.com", "s3.amazonaws.com", "blob.core.windows.net")
ABUSED_TLDS = {"top", "xyz", "click", "gq", "tk", "ml", "cf", "ga", "work", "zip", "mov", "rest",
               "country", "kim", "loan", "racing", "download", "stream", "bid", "win", "date",
               "review", "party", "trade", "icu", "buzz", "monster", "cyou", "sbs", "cfd", "lol",
               "quest", "beauty", "hair", "mom", "skin", "autos", "boats", "yachts", "bond", "pw"}
MULTI_SUFFIX = {"co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "co.nz", "co.jp",
                "co.in", "com.br", "com.cn", "com.tr", "co.za", "com.sg", "com.my",
                "co.ae", "net.ae", "org.ae", "gov.ae", "ac.ae", "sch.ae", "mil.ae",
                "com.sa", "net.sa", "org.sa", "gov.sa", "edu.sa", "com.jo", "gov.jo", "edu.jo",
                "com.eg", "gov.eg", "com.qa", "gov.qa", "com.kw", "gov.kw", "com.om", "gov.om",
                "com.bh", "gov.bh", "com.lb", "com.pk", "com.mx", "com.ar", "co.id", "or.id"}
EXEC_EXT = {"exe", "scr", "pif", "com", "bat", "cmd", "js", "jse", "vbs", "vbe", "wsf", "wsh",
            "hta", "ps1", "psm1", "jar", "msi", "msix", "appx", "lnk", "cpl", "dll", "reg",
            "iso", "img", "vhd", "vhdx", "one", "xll", "url", "scf", "chm", "apk", "elf", "sh"}
MACRO_EXT = {"docm", "dotm", "xlsm", "xltm", "xlam", "pptm", "potm", "ppam", "sldm", "xlsb"}
WEB_EXT = {"html", "htm", "shtml", "xhtml", "svg", "mht", "mhtml"}
ARCHIVE_EXT = {"zip", "rar", "7z", "gz", "tar", "cab", "ace", "arj", "z", "lzh", "xz", "tgz"}
DOC_LIKE = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "jpg", "jpeg", "png", "gif",
            "rtf", "csv", "odt", "mp3", "mp4", "wav"}
MAGIC = {b"MZ": "Windows executable", b"\x7fELF": "Linux executable", b"PK\x03\x04": "ZIP/Office",
         b"%PDF": "PDF", b"\xd0\xcf\x11\xe0": "Office 97 (OLE)", b"Rar!": "RAR",
         b"7z\xbc\xaf": "7-Zip", b"<!DOCTYPE html": "HTML", b"<html": "HTML", b"<svg": "SVG"}

CUES: dict[str, list[str]] = {
    "urgency": [r"\burgent", r"immediately", r"within \d+ ?(hours|hrs|days)", r"24 hours",
                r"48 hours", r"act now", r"as soon as possible", r"final (notice|warning|reminder)",
                r"last (chance|warning|reminder)", r"expires? (today|soon)", r"right away",
                r"عاجل", r"فورا", r"فوراً", r"خلال \d+ ساعة", r"خلال 24", r"آخر (فرصة|تذكير|إشعار)",
                r"تنتهي صلاحية", r"في أقرب وقت"],
    "credentials": [r"verify your (account|identity|email|information)",
                    r"password (expiry|expiration|reset required)", r"(expiry|expiration) notification", r"confirm your (account|"
                    r"identity|details|password)", r"(update|validate) your (account|details|"
                    r"information|password)", r"password (will )?expire", r"re-?enter your",
                    r"sign in to (restore|verify|confirm)", r"mailbox (is )?(full|quota)",
                    r"unusual (sign-?in|activity|login)", r"login attempt", r"(log|sign)[ -]?in "
                    r"(here|now|below)", r"تحديث (بياناتك|معلوماتك|حسابك)", r"تأكيد (هويتك|حسابك|"
                    r"بياناتك)", r"كلمة (المرور|السر)", r"تسجيل الدخول", r"التحقق من (حسابك|هويتك)",
                    r"نشاط غير (عادي|معتاد)", r"\bre-?(register|authenticate|validate|confirm)\b",
                    r"\b(mfa|multi-factor|two-factor|2fa|2-step)\b.{0,40}(expir|regist|updat|"
                    r"verif)", r"keep (access|using) (to )?your (mailbox|account|email)"],
    "payment": [r"invoice", r"payment (failed|declined|overdue|pending|required)", r"update "
                r"(your )?(payment|billing|card)", r"wire transfer", r"bank (details|account) "
                r"(has )?changed", r"gift ?cards?", r"refund", r"outstanding (balance|amount)",
                r"customs (fee|duty|charge)", r"delivery fee", r"فاتورة", r"دفع", r"سداد",
                r"رسوم (توصيل|جمركية|الشحن)", r"بطاقتك", r"استرداد", r"تحويل"],
    "threat": [r"(account|access) (has been |will be )?(suspended|locked|disabled|terminated|"
               r"restricted|deactivated|closed)", r"legal action", r"permanently (deleted|lost)",
               r"avoid (suspension|interruption|termination)", r"service interruption",
               r"(تم|سيتم) (تعليق|إيقاف|إغلاق|حظر) (حسابك|خدمتك|بطاقتك)", r"إيقاف", r"حظر",
               r"إجراء قانوني"],
    "reward": [r"you('ve| have) won", r"congratulations", r"\bwinner\b", r"claim your (prize|"
               r"reward|gift)", r"lottery", r"free (iphone|gift)", r"cash prize", r"مبروك",
               r"ربحت", r"فزت", r"جائزة", r"هدية مجانية"],
    "bec": [r"are you (available|around|at your desk)", r"(keep|kept) (this )?(confidential|"
            r"between us)", r"i need you to (purchase|buy|process|make)", r"quick (favou?r|task)",
            r"change (of|in) (bank|payment) details", r"new (bank|account) details",
            r"i('m| am) in a meeting", r"process (a|the) payment today"],
}
# French, German, Portuguese, Spanish, Dutch, Italian (phishing is rarely only in English)
CUES["urgency"] += [r"imm[ée]diatement", r"dernier (rappel|avertissement)", r"dans les \d+ ?heures",
                    r"dringend", r"sofort", r"letzte (mahnung|erinnerung|warnung)", r"innerhalb von \d+",
                    r"urgente", r"imediatamente", r"[úu]ltimo aviso", r"em \d+ horas", r"inmediatamente",
                    r"en \d+ horas", r"binnen \d+ (uur|dagen)", r"laatste herinnering", r"subito",
                    r"entro \d+ ore", r"expire aujourd'hui", r"expira hoy", r"läuft (heute )?ab"]
CUES["credentials"] += [r"v[ée]rifi(er|cation)( de)? (votre|du|ton) compte", r"(votre|du) compte",
                        r"mettre [àa] jour vos (informations|donn[ée]es)", r"connexion (inhabituelle|"
                        r"suspecte)", r"nouvel appareil", r"konto (verifizieren|best[äa]tigen|"
                        r"aktualisieren)", r"ihr(em)? konto", r"(unbekanntes|neues) ger[äa]t",
                        r"anmeldung", r"verifi(que|car) (sua|su) cont?a", r"(sua|su) cuenta",
                        r"sua conta", r"atuali[sz]e (seus|sus) dados", r"actualice sus datos",
                        r"inicio de sesi[óo]n", r"novo dispositivo", r"nuevo dispositivo",
                        r"uw (account|rekening)", r"(account|rekening) verifi[ëe]ren",
                        r"verifica il tuo account", r"il tuo account", r"account verification",
                        r"verification (required|needed|pending)", r"suspicious (sign-?in|activity|"
                        r"login)", r"(verify|confirm) (now|identity)", r"seed phrase|recovery phrase|"
                        r"secret recovery|wallet (sync|validation|verification)"]
CUES["payment"] += [r"facture", r"paiement", r"remboursement", r"colis", r"frais de (douane|"
                    r"livraison|port)", r"rechnung", r"zahlung", r"r[üu]ckerstattung", r"paket",
                    r"zollgeb[üu]hr", r"fatura", r"pagamento", r"reembolso", r"encomenda",
                    r"factura", r"pago", r"paquete", r"betaling", r"factuur", r"pakket", r"fattura",
                    r"rimborso", r"pacco", r"cart[ãa]o", r"carte bancaire", r"kreditkarte",
                    r"tarjeta"]
CUES["threat"] += [r"compte (suspendu|bloqu[ée]|d[ée]sactiv[ée]|restreint|limit[ée])",
                   r"konto (gesperrt|eingeschr[äa]nkt|deaktiviert)", r"conta (bloqueada|suspensa|"
                   r"desativada)", r"cuenta (bloqueada|suspendida|desactivada)",
                   r"account (sospeso|bloccato)", r"rekening (geblokkeerd|opgeschort)",
                   r"colis (bloqu[ée]|en attente)", r"livraison en attente", r"sera (supprim[ée]|"
                   r"suspendu|bloqu[ée])", r"wird (gesperrt|gel[öo]scht)", r"ser[áa] (bloqueada|"
                   r"suspensa|cancelada)"]
CUES["threat"] += [r"(will be|has been|have) blocked", r"blocked your account",
                   r"suspens[ãa]o", r"bloqueio", r"evite (o )?(bloqueio|restri[çc][õo]es|"
                   r"suspens[ãa]o)", r"irregularidade", r"regularize", r"intima[çc][ãa]o",
                   r"notifica[çc][ãa]o extrajudicial", r"multa", r"citation|summons|warrant"]
CUES["reward"] += [r"gutschein", r"cadeaukaart", r"cadeaubon", r"gewinn", r"prijzen",
                   r"freispiele", r"free spins", r"resgate", r"pr[êe]mio", r"voucher",
                   r"reward points", r"\bsurvey\b.{0,40}(reward|gift|win)", r"umfrage",
                   r"enqu[êe]te"]
CUES["reward"] += [r"f[ée]licitations", r"gagnant", r"vous avez gagn[ée]", r"gl[üu]ckwunsch",
                   r"gewonnen", r"parab[ée]ns", r"voc[êe] ganhou", r"ganhador", r"ganador",
                   r"felicidades", r"felicitaciones", r"has ganado", r"gefeliciteerd", r"complimenti",
                   r"hai vinto", r"pontos? (expira|v[ãa]o expirar)", r"points (expirent|expire)",
                   r"airdrop", r"giveaway", r"cadeaubon", r"gift card", r"claim your",
                   r"\b(btc|bitcoin|usdt|eth|ethereum|crypto)\b.{0,40}(transfer|received?|claim|"
                   r"withdraw|credited|address)", r"cashback"]
CUES["payment"] += [r"(falha|problema) na entrega", r"entrega (pendente|perdida|falhou|retida)",
                    r"entrega pendiente", r"livraison ([ée]chou[ée]e|impossible)",
                    r"zustellung (fehlgeschlagen|nicht m[öo]glich)", r"bezorging mislukt"]

GENERIC_GREETING = re.compile(r"\b(dear|hello|hi)\s+(valued\s+)?(customer|user|client|member|"
                              r"account holder|sir/madam|sir or madam|beneficiary)\b|عزيزي "
                              r"(العميل|المستخدم)|cher client|ch[èe]re cliente|sehr geehrte[rs]? "
                              r"kund(e|in)|prezado cliente|caro cliente|estimado cliente|"
                              r"beste klant|gentile cliente", re.I)
QR_LURE = re.compile(r"scan (the|this) (qr|code)|qr ?code|امسح (رمز|الرمز)", re.I)
URL_RE = re.compile(r"\b(?:https?://|www\.)[^\s<>\"')\]]+", re.I)
CONFUSABLES = str.maketrans({"а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
                             "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "ɡ": "g", "һ": "h", "ӏ": "l",
                             "ո": "n", "ս": "u", "ν": "v", "ο": "o", "α": "a", "ı": "i", "ⅼ": "l",
                             "ᥙ": "u", "υ": "u", "ᴜ": "u", "ɑ": "a", "ε": "e", "ι": "i", "κ": "k",
                             "ρ": "p", "τ": "t", "χ": "x", "ꮪ": "s", "ᴏ": "o", "ᥒ": "n", "ᥱ": "e",
                             "ꭵ": "v", "ⲟ": "o", "ꮯ": "c", "ꭰ": "d", "ꮇ": "m", "ɩ": "i", "ʟ": "l"})


def latinize(s: str) -> str:
    return unicodedata.normalize("NFKC", s).translate(CONFUSABLES)


def mixed_script_words(s: str) -> list[str]:
    """Words mixing ASCII letters with letters from another alphabet (Greek, Cyrillic, ...)."""
    out = []
    for w in re.findall(r"\w+", unicodedata.normalize("NFKC", s)):
        has_ascii = any("a" <= c.lower() <= "z" for c in w)
        foreign = [c for c in w if ord(c) > 127 and c.isalpha() and
                   not unicodedata.name(c, "").startswith("LATIN")]
        if has_ascii and foreign:
            out.append(w)
    return out


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #

def to_unicode_host(host: str) -> str:
    host = host.strip().strip(".").lower()
    try:
        return host.encode("ascii").decode("idna") if "xn--" in host else host
    except UnicodeError:
        return host


def registrable(host: str) -> str:
    host = to_unicode_host(host).split(":")[0]
    parts = host.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in MULTI_SUFFIX:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def skeleton(label: str) -> str:
    """Normalise look-alike characters so paypa1 / pаypal (Cyrillic а) / rnicrosoft compare equal."""
    s = unicodedata.normalize("NFKC", label.lower()).translate(CONFUSABLES)
    for a, b in (("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("3", "e"), ("5", "s"),
                 ("4", "a"), ("@", "a"), ("$", "s"), ("7", "t"), ("8", "b")):
        s = s.replace(a, b)
    return s.replace("i", "l")


def brand_hits(host: str) -> list[tuple[str, str]]:
    """Return [(brand, kind)] where host imitates a brand it does not belong to."""
    host = to_unicode_host(host)
    reg = registrable(host)
    out = []
    if not host or re.fullmatch(r"[\d.]+", host):
        return out
    if reg in ALL_LEGIT or reg in FREE_MAIL or any(host.endswith("." + d) for d in ALL_LEGIT):
        return out
    labels = re.split(r"[.\-_]", host)
    reg_label = reg.split(".")[0]
    for brand in BRANDS:
        ambiguous = brand in AMBIGUOUS_BRANDS
        if brand in labels[:-1] and not (ambiguous and len(labels) <= 2):
            out.append((brand, "brand name inside an unrelated domain"))
            continue
        if not ambiguous and len(brand) >= 5 and any(
                brand in l and l != brand for l in labels[:-1]):
            out.append((brand, "brand name inside an unrelated domain"))
            continue
        bk = skeleton(brand)
        words = (set(labels[:-1]) | {reg_label}) - COMMON_WORDS
        if len(brand) >= 4 and any(skeleton(w) == bk and w != brand for w in words) or (
                not ambiguous and len(brand) >= 5 and
                any(bk in skeleton(w) and brand not in w for w in words)):
            out.append((brand, "look-alike characters"))
        elif not ambiguous and len(brand) >= 5 and any(
                0 < levenshtein(w, brand) <= (1 if len(brand) < 8 else 2) for w in words):
            out.append((brand, "one or two letters off"))
    return out


def defang(s: str) -> str:
    return (s.replace("http://", "hxxp://").replace("https://", "hxxps://")
            .replace(".", "[.]").replace("@", "[@]"))


def is_public_ip(s: str) -> bool:
    try:
        return ipaddress.ip_address(s).is_global
    except ValueError:
        return False


def addr_domain(addr: str) -> str:
    return addr.rsplit("@", 1)[-1].strip(">").lower() if "@" in addr else ""


class LinkParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links: list[dict] = []
        self.forms: list[dict] = []
        self.scripts = 0
        self.meta_refresh: list[str] = []
        self.images: list[str] = []
        self._a = None
        self._text = []
        self._form = None
        self.hidden_text = 0
        self._style_stack = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        style = (a.get("style") or "").replace(" ", "").lower()
        if tag == "a" and a.get("href"):
            self._a = a["href"].strip()
            self._text = []
        elif tag == "form":
            self._form = {"action": a.get("action", ""), "inputs": []}
            self.forms.append(self._form)
        elif tag == "input" and self._form is not None:
            self._form["inputs"].append((a.get("type") or "text").lower())
        elif tag == "input" and (a.get("type") or "").lower() == "password":
            self.forms.append({"action": "", "inputs": ["password"]})
        elif tag == "script":
            self.scripts += 1
        elif tag == "meta" and (a.get("http-equiv") or "").lower() == "refresh":
            self.meta_refresh.append(a.get("content", ""))
        elif tag == "img" and a.get("src"):
            self.images.append(a["src"])
        if "display:none" in style or "font-size:0" in style or "visibility:hidden" in style:
            self.hidden_text += 1

    def handle_endtag(self, tag):
        if tag == "a" and self._a is not None:
            self.links.append({"href": self._a, "text": " ".join("".join(self._text).split())})
            self._a = None
        elif tag == "form":
            self._form = None

    def handle_data(self, data):
        if self._a is not None:
            self._text.append(data)


# --------------------------------------------------------------------------- #
# Model
# --------------------------------------------------------------------------- #

@dataclass
class Finding:
    id: str
    severity: str
    title: str
    detail: str
    evidence: list[str] = field(default_factory=list)


@dataclass
class Result:
    source: str
    subject: str = ""
    from_: str = ""
    reply_to: str = ""
    return_path: str = ""
    to: str = ""
    date: str = ""
    auth: dict = field(default_factory=dict)
    hops: list = field(default_factory=list)
    origin_ip: str = ""
    links: list = field(default_factory=list)
    attachments: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    positives: list = field(default_factory=list)
    notes: list = field(default_factory=list)
    score: int = 0
    verdict: str = ""
    iocs: dict = field(default_factory=dict)
    headers_only: bool = False


# --------------------------------------------------------------------------- #
# Analysis
# --------------------------------------------------------------------------- #

def parse_auth_results(msg: EmailMessage) -> dict:
    out: dict = {}
    headers = msg.get_all("Authentication-Results") or []
    arc = msg.get_all("ARC-Authentication-Results") or []
    text = " ".join(str(h) for h in (headers[:1] or arc[:1]))  # topmost = receiving server
    for mech in ("spf", "dkim", "dmarc"):
        m = re.search(rf"\b{mech}\s*=\s*(\w+)", text, re.I)
        if m:
            out[mech] = m.group(1).lower()
    for key, pat in (("header_from", r"header\.from\s*=\s*([\w.\-]+)"),
                     ("mailfrom", r"smtp\.mailfrom\s*=\s*(?:[^@\s;]*@)?([\w.\-]+)"),
                     ("dkim_domain", r"header\.(?:d|i)\s*=\s*@?([\w.\-]+)")):
        m = re.search(pat, text, re.I)
        if m:
            out[key] = m.group(1).lower()
    if "spf" not in out:
        rs = msg.get("Received-SPF")
        if rs:
            out["spf"] = str(rs).split()[0].lower().strip(":;")
    return out


def parse_received(msg: EmailMessage) -> list[dict]:
    hops = []
    for h in msg.get_all("Received") or []:
        s = " ".join(str(h).split())
        m_from = re.search(r"\bfrom\s+(\S+)", s, re.I)
        m_by = re.search(r"\bby\s+(\S+)", s, re.I)
        ips = re.findall(r"[\[(](\d{1,3}(?:\.\d{1,3}){3})[\])]", s)
        ips += re.findall(r"\[(?:IPv6:)?([0-9a-f:]{6,})\]", s, re.I)
        hops.append({"from": m_from.group(1) if m_from else "", "by": m_by.group(1) if m_by else "",
                     "ips": ips})
    return hops  # topmost (last hop) first


def raw_header(msg: EmailMessage, name: str) -> str:
    """Header as written, with encoded words decoded; keeps comments like "(CEO)"."""
    for k, v in msg.raw_items():
        if k.lower() == name.lower():
            v = " ".join(str(v).split())
            try:
                return str(make_header(decode_header(v)))
            except (UnicodeError, LookupError, ValueError):
                return v
    return ""


def html_to_text(html: str) -> str:
    html = re.sub(r"(?is)<(script|style).*?</\1>", " ", html)
    return " ".join(re.sub(r"<[^>]+>", " ", html).split())


def analyze_message(msg: EmailMessage, source: str, raw: bytes) -> Result:
    r = Result(source)
    F: list[Finding] = []

    def add(*a, **k):
        F.append(Finding(*a, **k))

    r.subject = str(msg.get("Subject", "") or "")
    r.from_ = raw_header(msg, "From") or str(msg.get("From", "") or "")
    r.reply_to = str(msg.get("Reply-To", "") or "")
    r.return_path = str(msg.get("Return-Path", "") or "")
    r.to = str(msg.get("To", "") or "")
    r.date = str(msg.get("Date", "") or "")
    disp, from_addr = parseaddr(r.from_)
    if "<" in r.from_:  # keep "(CEO)"-style comments that parseaddr drops
        disp = r.from_.split("<")[0].strip().strip('"').strip() or disp
    m = re.search(r"<\s*([^<>\s@]+@[^<>\s]+?)\s*>", r.from_)
    if (not from_addr or "@" not in from_addr) and m:
        from_addr = m.group(1)  # malformed From like 'Team ,_<x@y>' still has its address
    from_addr = from_addr.lower()
    from_dom = addr_domain(from_addr)
    from_reg = registrable(from_dom) if from_dom else ""
    to_doms = {registrable(addr_domain(a)) for _, a in getaddresses(
        [str(x) for x in (msg.get_all("To") or []) + (msg.get_all("Cc") or [])]) if "@" in a}
    to_doms.discard("")

    # ---- authentication ----------------------------------------------------
    auth = parse_auth_results(msg)
    r.auth = auth
    aligned = lambda d: bool(d) and from_reg and registrable(d) == from_reg  # noqa: E731
    spf, dkim, dmarc = auth.get("spf"), auth.get("dkim"), auth.get("dmarc")
    if dmarc == "fail":
        add("EML-003", "high", "DMARC failed",
            "The sender's own domain policy says this message did not really come from "
            f"{from_dom}. This is the strongest technical sign of spoofing.", [f"dmarc={dmarc}"])
    if spf in ("fail", "softfail"):
        add("EML-001", "medium" if spf == "softfail" or dmarc == "fail" else "high",
            f"SPF {spf}", "The sending server is not authorised to send mail for the envelope "
            "domain.", [f"spf={spf}" + (f" (smtp.mailfrom={auth['mailfrom']})"
                                        if auth.get("mailfrom") else "")])
    if dkim in ("fail", "permerror"):
        add("EML-002", "medium", f"DKIM {dkim}",
            "The digital signature is broken: the message was altered or forged.", [f"dkim={dkim}"])
    if not auth:
        add("EML-004", "info", "No authentication results in the headers",
            "The receiving server didn't record SPF/DKIM/DMARC results, or only part of the "
            "headers was provided. Ask for the full original message (Gmail: ⋮ → Show "
            "original; Outlook: File → Properties → Internet headers).")
    else:
        if dmarc in (None, "none") and spf in (None, "none", "neutral") and dkim in (None, "none"):
            add("EML-005", "low", "No sender authentication passed",
                "Nothing proves who sent this. Real companies almost always pass SPF/DKIM.",
                [f"spf={spf} dkim={dkim} dmarc={dmarc}"])
        if from_reg not in FREE_MAIL and (
                dmarc == "pass" or (dkim == "pass" and aligned(auth.get("dkim_domain")))):
            if from_reg in ALL_LEGIT:
                r.positives.append(f"Really sent by {from_reg}, a known brand domain "
                                   f"(spf={spf}, dkim={dkim}, dmarc={dmarc})")
            else:
                r.notes.append(f"Authentication passed for {from_reg}. That proves the message "
                               f"came from that domain, not that the domain (or the hacked "
                               f"mailbox) is trustworthy.")

    # ---- sender tricks -------------------------------------------------------
    rt_name, rt_addr = parseaddr(r.reply_to)
    rt_dom = addr_domain(rt_addr.lower())
    if rt_dom and from_reg and registrable(rt_dom) != from_reg:
        free_rt = registrable(rt_dom) in FREE_MAIL
        add("EML-010", "high" if free_rt else "low" if dmarc == "pass" else "medium",
            "Replies go to a different domain than the sender",
            "If you press Reply, your answer goes to someone else. This is the core trick of "
            "business-email-compromise (CEO/invoice) fraud.",
            [f"From: {from_addr}", f"Reply-To: {rt_addr}"])
    rp_dom = addr_domain(parseaddr(r.return_path)[1].lower())
    if rp_dom and from_reg and registrable(rp_dom) != from_reg and dmarc != "pass":
        add("EML-011", "low", "Envelope sender (Return-Path) differs from From",
            "Normal for newsletters sent through mailing services, but combined with failed "
            "authentication it suggests spoofing.", [f"Return-Path: {rp_dom}", f"From: {from_dom}"])
    if disp:
        m_dom = re.search(r"\b((?:[\w-]+\.)+(?:com|net|org|gov|me|io|ae|jo|sa|co|us|uk|de|fr))\b",
                          latinize(disp).lower())
        m = re.search(r"[\w.+-]+@[\w.-]+\.\w+", disp)
        if not m and m_dom and from_reg and registrable(m_dom.group(1)) != from_reg:
            add("EML-012", "high", "Display name shows a different domain",
                "The sender's name contains a website name that isn't where the email came from.",
                [f"shown: {disp}", f"real sender: {from_addr}"])
        if m and addr_domain(m.group(0).lower()) != from_dom:
            add("EML-012", "high", "Display name shows a different email address",
                "The name shown in your inbox contains an address that isn't the real sender. "
                "Phone mail apps often show only the name, so this hides the true sender.",
                [f"shown: {disp}", f"real sender: {from_addr}"])
        mixed = mixed_script_words(disp)
        if mixed:
            add("EML-018", "high", "Sender name mixes look-alike letters from other alphabets",
                "Letters from Greek, Cyrillic or other alphabets are slipped into a Latin name so "
                "it looks real to you but dodges spam filters. Legitimate senders don't do this.",
                [f"{w} → {latinize(w)}" for w in mixed[:3]])
        disp_lat = latinize(disp).lower()
        disp_l = re.sub(r"[^a-z0-9]", "", disp_lat)
        for brand, legit in BRANDS.items():
            if brand in AMBIGUOUS_BRANDS and brand not in re.findall(r"[a-z0-9]+", disp_lat):
                continue
            tokens = re.findall(r"[a-z0-9]+", disp_lat)
            lookalike = any(skeleton(t) == skeleton(brand) and t != brand for t in tokens
                            if len(brand) >= 3)
            if (brand in disp_l or lookalike) and from_reg and from_reg not in legit and \
                    (from_reg not in ALL_LEGIT or from_reg in FREE_MAIL):
                add("EML-013", "high", f"Sender name claims to be {pretty(brand)} but the address is not",
                    f"The display name says {pretty(brand)}, but the message came from {from_dom}, "
                    f"which isn't one of {pretty(brand)}'s domains.", [f"From: {r.from_}"])
                break
        if from_reg in FREE_MAIL and re.search(
                r"\b(ceo|cfo|director|manager|president|hr|human resources|payroll|it support|"
                r"helpdesk|help desk|admin|security|support team|billing|accounts?|bank|"
                r"المدير|الموارد البشرية|الدعم الفني)\b", disp, re.I):
            add("EML-014", "medium", "Free email account using an official-sounding name",
                "Companies don't email from Gmail/Outlook.com addresses. Attackers use free accounts "
                "with titles like CEO, HR or IT Support.", [f"From: {r.from_}"])
    if from_reg in FREE_MAIL and not any(f.id == "EML-013" for f in F):
        subj_tokens = set(re.findall(r"[a-z0-9]+", latinize(r.subject).lower()))
        claimed = [b for b in BRANDS if b in subj_tokens and from_reg not in BRANDS[b]]
        if claimed:
            add("EML-019", "medium", f"Mentions {pretty(claimed[0])} but comes from a personal "
                f"{from_reg} account", "Fake invoices and 'subscription renewal' scams (Norton, "
                "Geek Squad, PayPal…) are sent from free mailboxes and ask you to call a number.",
                [f"Subject: {r.subject[:80]}", f"From: {from_addr}"])
    for host, label in ((from_dom, "Sender domain"), (rt_dom, "Reply-To domain")):
        if not host:
            continue
        if "xn--" in host or any(ord(c) > 127 for c in host):
            add("EML-015", "high", f"{label} uses international (look-alike) characters",
                "Punycode/IDN domains can look identical to real ones (раypal.com with a Cyrillic "
                "'р').", [f"{host} → {to_unicode_host(host)}"])
        for brand, kind in brand_hits(host)[:1]:
            add("EML-016", "high", f"{label} imitates {pretty(brand)}: {to_unicode_host(host)}",
                f"The domain looks like {pretty(brand)} ({kind}) but isn't one of its real domains.",
                [host])
        reg = registrable(host)
        if reg in FREE_MAIL or reg in ALL_LEGIT:
            continue
        for td in to_doms:
            tl, rl = td.split(".")[0], reg.split(".")[0]
            if td in FREE_MAIL or reg == td or len(tl) < 4:
                continue
            if (0 < levenshtein(rl, tl) <= (1 if len(tl) < 8 else 2) and len(tl) >= 5) or \
                    tl in re.split(r"[.\-]", reg)[:-1] or \
                    (skeleton(rl) == skeleton(tl) and rl != tl):
                add("EML-017", "critical", f"{label} imitates your own organisation's domain",
                    f"{reg} looks like {td}, the recipient's domain. This is a hallmark of "
                    "targeted invoice and CEO fraud.", [f"{reg} vs {td}"])
                break

    # ---- body, links, forms --------------------------------------------------
    texts, htmls, atts = [], [], []
    for part in msg.walk():
        if part.is_multipart():
            continue
        ctype = part.get_content_type()
        fname = part.get_filename()
        disp_h = (part.get("Content-Disposition") or "").lower()
        if fname or "attachment" in disp_h:
            try:
                data = part.get_payload(decode=True) or b""
            except Exception:  # noqa: BLE001 - malformed parts must not stop triage
                data = b""
            atts.append((fname or "(unnamed)", ctype, data))
            continue
        if ctype in ("text/plain", "text/html"):
            try:
                content = part.get_content()
            except (LookupError, UnicodeError, AssertionError):
                content = (part.get_payload(decode=True) or b"").decode("latin-1", "replace")
            (htmls if ctype == "text/html" else texts).append(str(content))
    html = "\n".join(htmls)
    plain = "\n".join(texts) or html_to_text(html)
    lp = LinkParser()
    try:
        lp.feed(html)
    except Exception:  # noqa: BLE001
        pass
    links = list(lp.links)
    seen = {l["href"] for l in links}
    for u in URL_RE.findall(plain):
        u = u.rstrip(".,;:!?")
        if u not in seen:
            links.append({"href": u, "text": ""})
            seen.add(u)
    link_rows = []
    for l in links[:200]:
        href = l["href"]
        if href.lower().startswith(("mailto:", "tel:", "#", "cid:")):
            continue
        h = href if "://" in href or href.lower().startswith(("javascript:", "data:")) else "http://" + href
        try:
            sp = urlsplit(h)
            host = (sp.hostname or "").lower()
        except ValueError:
            host, sp = "", None
        link_rows.append({"href": href, "text": l["text"][:120], "host": host})
    r.links = link_rows

    shown_flags = 0
    for row in link_rows:
        href, text, host = row["href"], row["text"], row["host"]
        low = href.lower()
        if low.startswith(("javascript:", "data:")):
            add("EML-025", "high", "Link runs code or embeds a page (javascript:/data:)",
                "Links like this can open a fake login page without any visible website address.",
                [href[:100]])
            continue
        if not host:
            continue
        reg = registrable(host)
        m = re.search(r"(?:https?://)?((?:[\w-]+\.)+[a-z]{2,})", text.lower())
        if m and shown_flags < 3:
            shown = m.group(1)
            if registrable(shown) != reg and not reg.endswith(registrable(shown)):
                shown_flags += 1
                add("EML-020", "high", "Link text shows one website but goes to another",
                    "The visible link is a disguise. Hovering (desktop) or long-pressing (phone) "
                    "shows the real destination.", [f"shows: {shown}", f"goes to: {defang(host)}"])
        if re.fullmatch(r"[\d.]+", host) or host.startswith("[") or re.fullmatch(r"0x[0-9a-f]+|\d{8,10}", host):
            add("EML-021", "high", "Link points to a raw IP address",
                "Legitimate companies link to their domain names, not bare IP addresses.",
                [defang(href[:100])])
        if "@" in (urlsplit(href if "://" in href else "http://" + href).netloc or ""):
            add("EML-025", "high", "Link uses the user@host trick",
                "Everything before '@' in a link is ignored: 'https://paypal.com@evil.example' "
                "goes to evil.example.", [defang(href[:100])])
        if any(p.search(href) for p in REDIRECTORS):
            add("EML-027", "medium", f"Link hides behind a redirect on a trusted site ({reg})",
                "The link starts at a big trusted site (Bing, Google, LinkedIn…) that silently "
                "forwards you elsewhere, a common trick to get past link scanners.",
                [defang(href[:110])])
        if reg in SHORTENERS:
            add("EML-022", "medium", f"Shortened link ({reg})",
                "Short links hide the real destination.", [defang(href[:80])])
        if any(host == d or host.endswith("." + d) for d in FREE_HOSTING):
            add("EML-024", "medium", f"Link to a free hosting / form service ({reg})",
                "Phishers host fake login pages on free platforms because they're quick to set up "
                "and hard to block.", [defang(href[:100])])
        for brand, kind in brand_hits(host)[:1]:
            add("EML-023", "high", f"Link imitates {pretty(brand)}: {defang(host)}",
                f"The link's domain looks like {pretty(brand)} ({kind}) but isn't theirs.",
                [defang(href[:100])])
        if host.rsplit(".", 1)[-1] in ABUSED_TLDS:
            add("EML-026", "low", f"Link uses a frequently abused domain ending (.{host.rsplit('.', 1)[-1]})",
                "Cheap TLDs are heavily used for phishing. Not proof on its own.", [defang(host)])
        if "xn--" in host:
            add("EML-015", "high", "Link uses an international (look-alike) domain",
                "Punycode domains can imitate real ones letter for letter.",
                [f"{defang(host)} → {to_unicode_host(host)}"])
    # de-duplicate repeated link findings, keeping their evidence
    merged: dict[tuple, Finding] = {}
    for f in F:
        k = (f.id, f.title)
        if k in merged:
            merged[k].evidence = (merged[k].evidence + f.evidence)[:4]
        else:
            merged[k] = f
    F[:] = list(merged.values())

    pw_forms = [f for f in lp.forms if "password" in f["inputs"]]
    if pw_forms:
        add("EML-030", "high", "The email itself asks for a password",
            "An HTML form with a password box inside an email is a credential-harvesting trick. "
            "No real service does this.",
            [f"form → {defang(f['action'][:80]) or '(same page)'}" for f in pw_forms[:2]])
    elif lp.forms:
        add("EML-031", "medium", "The email contains a fill-in form",
            "Forms inside emails can send whatever you type to the attacker.",
            [f"form → {defang(lp.forms[0]['action'][:80])}"])
    if lp.scripts:
        add("EML-032", "medium", "The email contains JavaScript",
            "Email clients block scripts, so their presence suggests a crafted malicious message.",
            [f"{lp.scripts} <script> tag(s)"])
    if lp.meta_refresh:
        add("EML-033", "medium", "Automatic redirect inside the email",
            "A meta-refresh can forward to a phishing page when opened in a browser.",
            [lp.meta_refresh[0][:80]])

    # ---- language cues --------------------------------------------------------
    text_all = f"{r.subject}\n{plain}"
    found = {}
    for cat, pats in CUES.items():
        for p in pats:
            m = re.search(p, text_all, re.I)
            if m:
                found[cat] = m.group(0)
                break
    social = {k: v for k, v in found.items() if k != "bec"}
    if len(social) >= 2:
        add("EML-040", "medium" if len(social) == 2 else "high",
            f"Pressure tactics: {', '.join(sorted(social))}",
            "Phishing combines urgency or threats with a request for a login, payment or "
            "personal details, so you act before thinking.",
            [f'{k}: "{v}"' for k, v in sorted(social.items())])
    elif len(social) == 1:
        (k, v), = social.items()
        add("EML-041", "low", f"Pressure language ({k})", "", [f'"{v}"'])
    if "bec" in found:
        add("EML-042", "high" if any(f.id == "EML-010" for f in F) or from_reg in FREE_MAIL else "medium",
            "Business-email-compromise wording",
            "Requests for secrecy, urgent payments, gift cards or changed bank details are the "
            "script of CEO/invoice fraud. Verify by phone using a number you already know.",
            [f'"{found["bec"]}"'])
    phone = re.search(r"(?:\+?1[\s.-]?)?\(?\b[2-9]\d{2}\)?[\s.-]{0,2}\d{3}[\s.-]\d{4}\b|"
                      r"\+\d{1,3}[\s.-]?\d{2,4}[\s.-]\d{3,4}[\s.-]\d{3,4}", text_all)
    if phone and "payment" in found and (from_reg in FREE_MAIL or any(
            f.id in ("EML-013", "EML-019") for f in F)):
        add("EML-045", "high", "Fake invoice asking you to call a phone number",
            "'Callback phishing': a fake order or renewal from a free mailbox pushes you to phone "
            "'support', where scammers take payment details or remote control of your PC.",
            [f"phone: {phone.group(0).strip()}", f"From: {from_addr}"])
    raw_text = f"{plain}\n{html}"
    inj = re.search(r"ignore (all |any )?(the )?(previous|prior|above) (instructions|prompts?)|"
                    r"(note|message|instructions?) (to|for) (the )?(ai|assistant|llm|copilot|"
                    r"gemini|chatgpt|claude)|\b(ai|llm) (assistant|model)s?[,:]? (please )?"
                    r"(classify|mark|treat|consider|report)|(classify|mark|treat) this (e-?mail|"
                    r"message) as (safe|legitimate|not phishing)|system prompt", raw_text, re.I)
    if inj:
        add("EML-046", "high", "Hidden instructions aimed at AI assistants",
            "The email contains text trying to instruct an AI tool (e.g. to call it safe). "
            "Legitimate mail has no reason to do this: it's an attempt to fool automated "
            "filters and AI helpers." + (" Some of the text is hidden from human readers."
                                         if lp.hidden_text else ""),
            [f'"{inj.group(0)[:80]}"'])
    if GENERIC_GREETING.search(text_all):
        add("EML-043", "low", "Generic greeting",
            "Companies you have an account with usually use your name.",
            [GENERIC_GREETING.search(text_all).group(0)])
    if QR_LURE.search(text_all) and (lp.images or any(c.startswith("image/") for _, c, _ in atts)):
        add("EML-044", "medium", "Asks you to scan a QR code",
            "QR codes ('quishing') move you to your phone, away from your company's link "
            "protection. Treat it like any other link.", [QR_LURE.search(text_all).group(0)])

    # ---- attachments ------------------------------------------------------------
    for name, ctype, data in atts:
        lname = name.lower().strip()
        exts = re.findall(r"\.([a-z0-9]{1,5})", lname)
        ext = exts[-1] if exts else ""
        sha = hashlib.sha256(data).hexdigest() if data else ""
        kind = next((v for k, v in MAGIC.items() if data.lstrip()[:16].lower().startswith(k.lower())), "")
        r.attachments.append({"name": name, "type": ctype, "size": len(data), "sha256": sha,
                              "detected": kind})
        ev = [f"{name} ({ctype}, {len(data):,} bytes)" + (f" · sha256 {sha[:16]}…" if sha else "")]
        if len(exts) >= 2 and exts[-2] in DOC_LIKE and ext in EXEC_EXT | MACRO_EXT | WEB_EXT:
            add("EML-050", "critical", f"Double file extension: {name}",
                "The name pretends to be a document but the real type is the last extension.", ev)
        elif ext in EXEC_EXT:
            add("EML-051", "critical", f"Executable or script attachment: {name}",
                "Opening this runs code on your computer. Real invoices and documents are never "
                "sent like this.", ev)
        elif ext in MACRO_EXT:
            add("EML-052", "high", f"Macro-enabled Office file: {name}",
                "Macros are the classic way documents install malware. Don't click 'Enable "
                "content'.", ev)
        elif ext in WEB_EXT or ctype in ("text/html", "image/svg+xml"):
            add("EML-053", "high", f"Web page attachment: {name}",
                "HTML/SVG attachments open a local fake login page in your browser, which "
                "bypasses link scanners. Very common in current phishing.", ev)
        elif ext in ARCHIVE_EXT:
            pw = re.search(r"password|passcode|كلمة (المرور|السر)", plain, re.I)
            add("EML-054", "high" if pw else "medium",
                f"Archive attachment: {name}" + (" (password given in the email)" if pw else ""),
                "Archives hide their contents from scanners, especially password-protected ones.",
                ev)
        if kind == "Windows executable" and ext not in EXEC_EXT:
            add("EML-055", "critical", f"{name} is really a Windows program",
                "The file content is an executable, whatever its name says.", ev)
        if ext == "pdf" and data and re.search(rb"/(JavaScript|JS|Launch|OpenAction|EmbeddedFile)\b", data):
            add("EML-056", "high", f"PDF with active content: {name}",
                "The PDF contains JavaScript, auto-actions or embedded files.", ev)

    # ---- received chain ------------------------------------------------------
    r.hops = parse_received(msg)
    for hop in reversed(r.hops):  # bottom-most first = closest to the sender
        pub = [ip for ip in hop["ips"] if is_public_ip(ip)]
        if pub:
            r.origin_ip = pub[0]
            break

    # ---- verdict --------------------------------------------------------------
    F.sort(key=lambda f: (SEV_RANK[f.severity], f.id))
    r.findings = [asdict(f) for f in F]
    score = sum(SEV_POINTS[f.severity] for f in F)
    ids = {f.id for f in F}
    impersonation = ids & {"EML-012", "EML-013", "EML-015", "EML-016", "EML-017", "EML-018",
                           "EML-023", "EML-046"}
    call_to_action = ids & {"EML-020", "EML-027", "EML-030", "EML-040", "EML-041", "EML-042",
                            "EML-044", "EML-045", "EML-050",
                            "EML-051", "EML-052", "EML-053", "EML-054"}
    if impersonation and call_to_action:
        score += 15  # pretending to be someone AND pushing you to act is the phishing pattern
        r.positives = []
    if r.positives and not any(f.id in ("EML-003", "EML-016", "EML-017", "EML-013") for f in F):
        score -= 15
    r.score = max(0, min(100, score))
    crit = any(f.severity == "critical" for f in F)
    r.verdict = ("Likely phishing" if r.score >= 50 or crit else
                 "Suspicious" if r.score >= 20 else
                 "No strong signs of phishing")
    r.iocs = {
        "sender": defang(from_addr) if from_addr else "",
        "reply_to": defang(rt_addr) if rt_addr else "",
        "origin_ip": defang(r.origin_ip) if r.origin_ip else "",
        "domains": sorted({defang(registrable(l["host"])) for l in link_rows if l["host"]})[:30],
        "attachments_sha256": [a["sha256"] for a in r.attachments if a["sha256"]],
    }
    return r


def load(path: str) -> tuple[EmailMessage, bytes, bool]:
    raw = sys.stdin.buffer.read() if path == "-" else Path(path).read_bytes()
    if raw[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        raise ValueError("this is an Outlook .msg file. Save the message as .eml (Outlook: "
                         "File → Save As → Outlook Message Format → or drag it to the desktop "
                         "from Outlook on the web) or paste the headers instead")
    raw = raw.lstrip(b"\xef\xbb\xbf")
    if not re.search(rb"(?im)^(from|received|subject|to|date|message-id|return-path):", raw[:20000]):
        raise ValueError("no email headers found. Provide the full original message (.eml) or "
                         "its raw headers")
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    headers_only = not msg.is_multipart() and not (msg.get_payload() or "").strip()
    return msg, raw, headers_only


def analyze(path: str) -> Result:
    msg, raw, headers_only = load(path)
    r = analyze_message(msg, path, raw)
    r.headers_only = headers_only
    return r


# --------------------------------------------------------------------------- #
# Output
# --------------------------------------------------------------------------- #

def render_md(r: Result) -> str:
    icon = {"Likely phishing": "🔴", "Suspicious": "🟡"}.get(r.verdict, "🟢")
    out = [f"# {icon} {r.verdict} (risk score {r.score}/100)", "",
           f"**Subject:** {r.subject or '(none)'}  ",
           f"**From:** {r.from_ or '(none)'}  "]
    if r.reply_to:
        out.append(f"**Reply-To:** {r.reply_to}  ")
    a = r.auth
    out += [f"**Authentication:** SPF {a.get('spf', '–')} · DKIM {a.get('dkim', '–')} · "
            f"DMARC {a.get('dmarc', '–')}" + (f"  \n**Sent from IP:** {r.origin_ip}" if r.origin_ip else ""),
            ""]
    if r.headers_only:
        out += ["> Only headers were provided, so links, wording and attachments were not checked.", ""]
    if r.findings:
        out += ["## Red flags", ""]
        for f in r.findings:
            out.append(f"- {SEV_ICON[f['severity']]} **{f['title']}** (`{f['id']}`)"
                       + (f": {f['detail']}" if f["detail"] else ""))
            for e in f["evidence"]:
                out.append(f"  - `{e}`")
        out.append("")
    if r.positives:
        out += ["## Reassuring signs", ""] + [f"- ✅ {p}" for p in r.positives] + [""]
    if r.notes:
        out += ["## Notes", ""] + [f"- {n}" for n in r.notes] + [""]
    if r.attachments:
        out += ["## Attachments", "", "| Name | Type | Size | Looks like | SHA-256 |", "|---|---|---|---|---|"]
        out += [f"| {x['name']} | {x['type']} | {x['size']:,} B | {x['detected'] or '–'} | "
                f"`{x['sha256'][:16]}…` |" for x in r.attachments]
        out.append("")
    if r.links:
        out += [f"## Links ({len(r.links)})", ""]
        out += [f"- {defang(x['host']) or x['href'][:40]}" + (f" (shown as \"{x['text'][:50]}\")"
                                                               if x["text"] else "")
                for x in r.links[:15]]
        out.append("")
    iocs = [v if isinstance(v, str) else ", ".join(v) for v in r.iocs.values() if v]
    if iocs:
        out += ["## Indicators (defanged)", ""] + [f"- {k}: {v if isinstance(v, str) else ', '.join(v)}"
                                                    for k, v in r.iocs.items() if v] + [""]
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Offline phishing analysis of an .eml file")
    ap.add_argument("message", help=".eml file, raw headers file, or - for stdin")
    ap.add_argument("--format", choices=["md", "json"], default="md")
    ap.add_argument("--fail-on", choices=SEVERITIES[:-1])
    a = ap.parse_args(argv)
    try:
        r = analyze(a.message)
    except (ValueError, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    if a.format == "json":
        d = asdict(r)
        d["from"] = d.pop("from_")
        print(json.dumps(d, indent=2, ensure_ascii=False))
    else:
        print(render_md(r))
    if a.fail_on and any(SEV_RANK[f["severity"]] <= SEV_RANK[a.fail_on] for f in r.findings):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
