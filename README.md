<div align="center">
  <h1> 𝓖𝓪𝔃𝓲 𝓜. 𝓚𝓮𝓶𝓪𝓵 </h1>
</div>

# loriel-phish-analyzer

[![CI](https://github.com/LorieL06/loriel-phish-analyzer/actions/workflows/ci.yml/badge.svg)](https://github.com/LorieL06/loriel-phish-analyzer/actions/workflows/ci.yml)

A small offline CLI for the most common SOC L1 ticket: "is this email phishing?".
Give it one or more `.eml` files and it parses them safely, checks headers, links,
attachments and wording, then gives a risk score with the reasons behind it, a
defanged IOC list and a Markdown report you can paste straight into a ticket.

Pure Python 3.11+ standard library. No email content is ever rendered or executed
and nothing leaves the machine unless you turn on the optional VirusTotal hash lookup.

## What it checks

| Area | Checks |
| --- | --- |
| Headers | From vs Reply-To vs Return-Path domains, display name carrying another address or a brand name, lookalike sender domain, Message-ID domain, phishing kit / bulk mailer `X-Mailer`, missing or duplicate headers |
| Authentication | `Authentication-Results` parsing (SPF, DKIM, DMARC), `Received-SPF` fallback, DKIM domain alignment |
| Received chain | Hops parsed oldest first with host, IP, protocol, timestamp and delay; long delays and clocks going backwards |
| URLs | Text and HTML extraction, anchor text vs real href, punycode and mixed alphabet (homograph) domains, lookalikes of protected brands (edit distance + confusable characters), shorteners, raw and obfuscated IP hosts, `user@host` tricks, abused TLDs, credential words in the path, HTML forms, `javascript:` / `data:` links |
| Attachments | Magic byte detection (PE, ELF, OLE2, OOXML, PDF, ZIP, RAR, 7z, ISO, LNK, RTF, HTML, images...), declared MIME vs real content, extension vs content, double extensions, RTLO tricks, macro enabled Office files, VBA inside OOXML, archives, password protected ZIPs, executables inside ZIPs, SHA-256 / SHA-1 / MD5, local hash blocklist |
| Body | Urgency, credential and payment wording in Turkish and English, hidden HTML text, zero width characters, scripts, iframes, meta refresh |

Protected brands live in [`src/phish_analyzer/data/brands.json`](src/phish_analyzer/data/brands.json)
(Turkish banks, e-Devlet, PTT, popular shops and global brands as examples).
Pass `--brands my_brands.json` to use your own company domains.

## Quick start

```bash
git clone https://github.com/LorieL06/loriel-phish-analyzer.git
cd loriel-phish-analyzer
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

phish-analyzer analyze samples
phish-analyzer analyze samples/credential_phish_lookalike.eml -f markdown -o triage.md \
  --iocs-csv iocs.csv --iocs-json iocs.json --stix bundle.stix.json
```

Other commands:

| Command | What it does |
| --- | --- |
| `phish-analyzer analyze suspicious.eml -f json` | machine readable result |
| `phish-analyzer analyze inbox_export/ --fail-on suspicious` | exit code 1 if any message looks bad |
| `cat mail.eml \| phish-analyzer analyze -` | read from stdin |
| `phish-analyzer brands` | list protected brands |
| `phish-analyzer defang https://evil.example.net/login` | prints `hxxps://evil[.]example[.]net/login` |

Exit codes: `0` done, `1` a message reached the `--fail-on` verdict, `2` input error.

## Example

Terminal output for the BEC sample:

```text
bec_reply_to.eml
  verdict : likely phishing (88/100)
  subject : Acil odeme
  from    : Mehmet Yilmaz <mehmet[.]yilmaz[@]example[.]com>
  auth    : spf=softfail dkim=none dmarc=fail
  urls    : 0  attachments: 0  hops: 2
  factors :
    +25  AUTH-004      DMARC failed [dmarc=fail]
    +20  HDR-001       Reply-To points to a different domain than From [from=example[.]com reply-to=example[.]net]
    +10  BODY-001      Urgent or threatening language [acil, gizli tutun]
    +10  BODY-003      Payment, invoice or money transfer request [iban, havale]
    +10  HDR-002       Return-Path domain differs from From [from=example[.]com return-path=example[.]net]
    +8   AUTH-002      SPF soft fail [spf=softfail]
    +5   HDR-005       Message-ID domain differs from From [message-id=out[.]example[.]net from=example[.]com]
```

Markdown report for the lookalike bank sample (cut for length, full file has auth,
Received hops, URLs, attachments and recommended actions):

### Phishing triage: credential_phish_lookalike.eml

**Verdict:** LIKELY PHISHING  
**Risk score:** 100/100

| Field | Value |
| --- | --- |
| Subject | Hesabınız geçici olarak askıya alındı |
| From | Akbank Güvenlik &lt;guvenlik[@]akbank-guvenlik[.]example[.]net&gt; |
| Reply-To | - |
| Return-Path | bounce[@]mailer[.]example[.]org |
| To | ayse[.]demir[@]example[.]org |
| Date | Tue, 15 Dec 2026 03:14:40 +0300 |
| Message-ID | &lt;a81f7c2e9d[@]mailer[.]example[.]org&gt; |

#### Contributing factors

| Points | Rule | Finding | Evidence |
| ---: | --- | --- | --- |
| 30 | URL-006 | Domain imitates Akbank (lookalike) | hxxp://secure[.]akbannk[.]example[.]net/giris/dogrula?ref=8812 label=akbannk |
| 25 | AUTH-004 | DMARC failed | dmarc=fail |
| 25 | HDR-009 | Sender domain imitates Akbank (brand-in-domain) | akbank-guvenlik[.]example[.]net |
| 25 | URL-009 | Link text shows a different domain than the real target | text=www[.]akbank[.]com href=hxxp://secure[.]akbannk[.]example[.]net/giris/dogrula?ref=8812 |
| 20 | HDR-004 | Display name uses the Akbank brand from a non-Akbank domain | name='Akbank Güvenlik' domain=akbank-guvenlik[.]example[.]net |
| 15 | BODY-002 | Asks for credentials or account verification | hesabinizi dogrula, olagandisi |
| 10 | BODY-001 | Urgent or threatening language | 24 saat icinde, askiya alin |
| 10 | BODY-005 | HTML contains hidden text | 'kargo takip bilgilendirme kampanya' |
| 10 | HDR-002 | Return-Path domain differs from From | from=akbank-guvenlik[.]example[.]net return-path=mailer[.]example[.]org |
| 10 | HDR-007 | Bulk or phishing kit mailer in headers | PHPMailer 6.9.1 (hxxps://github[.]com/PHPMailer/PHPMailer) |
| 8 | AUTH-002 | SPF soft fail | spf=softfail |
| 8 | URL-008 | Credential themed words in URL path | giris, dogrula |
| 5 | HDR-005 | Message-ID domain differs from From | message-id=mailer[.]example[.]org from=akbank-guvenlik[.]example[.]net |

#### IOCs to block

- email-addr: `guvenlik[@]akbank-guvenlik[.]example[.]net`
- domain-name: `akbank-guvenlik[.]example[.]net`
- email-addr: `bounce[@]mailer[.]example[.]org`
- domain-name: `mailer[.]example[.]org`
- url: `hxxp://secure[.]akbannk[.]example[.]net/giris/dogrula?ref=8812`
- domain-name: `secure[.]akbannk[.]example[.]net`
- ipv4-addr: `203[.]0[.]113[.]45`

## Scoring

Every rule has fixed points. A rule counts once even if it matches several
times (five lookalike links do not add up to five times the points), and the
total is capped at 100.

| Score | Verdict |
| --- | --- |
| 0 to 24 | clean |
| 25 to 59 | suspicious |
| 60 and up | likely phishing |

Strong signals carry the most weight: homograph domain (35), lookalike domain (30),
double extension (30), DMARC fail (25), link text pointing somewhere else (25),
display name with a different address (25). Weak signals like a Message-ID mismatch
or a slow relay hop only add a few points so they cannot flip a verdict alone.
Every factor is listed with its evidence so an analyst can disagree with it.

## IOC export

* CSV and JSON: every observable (sender, Reply-To, Return-Path, URLs, domains,
  public relay IPs, attachment hashes), defanged, with a `flagged` column.
* STIX 2.1: a bundle with an `identity`, one `indicator` per flagged IOC and a
  `report` that references them. Indicator ids are stable (UUIDv5) so the same
  IOC from two tickets dedupes in a TIP.

Flagging rules: anything a rule pointed at is flagged. When the verdict is likely
phishing everything else is flagged too, except the official domains of protected
brands and a From address that failed DMARC (it is spoofed, blocking it would hit
the real sender).

## VirusTotal (optional, off by default)

```bash
export VT_API_KEY=...
phish-analyzer analyze invoice.eml --vt
```

Only attachment SHA-256 hashes are sent, never files or email content. At most
four lookups per run to stay inside the free API limit. Tests mock the client and
block all sockets.

## Docker

```bash
docker build -t phish-analyzer .
docker run --rm -v "$PWD/samples:/mail:ro" phish-analyzer analyze /mail
```

The image is `python:3.12-slim`, installs only the package and runs as an unprivileged user.

## Layout

```text
src/phish_analyzer/
  parser.py       safe .eml parsing, size and part limits
  headers.py      sender, Reply-To, Return-Path, Message-ID, mailer checks
  auth.py         Authentication-Results / Received-SPF parsing
  received.py     Received chain hops and delays
  urls.py         URL extraction and URL rules
  html_scan.py    HTML links, forms and hidden text
  brands.py       brand list, confusables, edit distance, lookalike matching
  domains.py      registrable domain, IP helpers, defang
  attachments.py  magic bytes, hashes, attachment rules
  body.py         TR / EN keyword sets and HTML tricks
  vt.py           optional VirusTotal hash lookup
  scoring.py      points and verdicts
  iocs.py         CSV / JSON / STIX 2.1 export
  report.py       Markdown and terminal reports
  analyzer.py     ties everything together
  cli.py          command line
samples/          synthetic emails (example.com / example.net, documentation IPs)
scripts/          sample generator
```

## Limitations

* Rules and keyword lists are heuristics. A clean verdict is not a guarantee,
  and newsletters with heavy tracking can score a few points.
* The registrable domain logic uses a short built-in suffix list, not the full
  Public Suffix List.
* Header results are trusted as written. A forged `Authentication-Results` added
  before your own gateway would be believed; in production read only the header
  your MTA adds.
* Attachments are identified by magic bytes and ZIP listings only. Nothing is
  unpacked beyond the ZIP directory, no sandboxing, no OCR for image-only phish.
* No live URL checks (no DNS, WHOIS or page fetch) by design.

## TR

Bu araç SOC L1 analistinin en sık aldığı işi, şüpheli e-posta incelemesini hızlandırmak
için yazıldı. `.eml` dosyasını güvenli şekilde ayrıştırır (içerik çalıştırılmaz,
gösterilmez), başlıkları, SPF/DKIM/DMARC sonuçlarını, Received zincirini, linkleri,
ekleri ve metindeki aciliyet, şifre ve ödeme ifadelerini (Türkçe ve İngilizce) kontrol eder.

Sonuçta 0 ile 100 arası bir risk puanı, her puanın nedeni, karar (temiz / şüpheli /
büyük ihtimalle oltalama), defang edilmiş IOC listesi (CSV, JSON, STIX 2.1) ve
tikete yapıştırılabilir bir Markdown rapor üretir. Garanti, Akbank, e-Devlet gibi
markaların taklit alan adları (akbannk, punycode ile yazılmış, Kiril harfli paypal vb.) yakalanır,
kendi kurum alan adlarınızı `--brands` ile ekleyebilirsiniz.

```bash
pip install -e ".[dev]"
phish-analyzer analyze samples -f markdown -o rapor.md --stix iocs.stix.json
```

`samples/` klasöründeki tüm e-postalar sahtedir, example.com / example.net alan
adlarını ve dokümantasyon IP aralıklarını kullanır, eklerin içi zararsız metindir.

## License

MIT, see [LICENSE](LICENSE).
