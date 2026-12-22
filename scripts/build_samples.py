from __future__ import annotations

import base64
import io
import sys
import zipfile
from email.header import Header
from pathlib import Path

OUT = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent / "samples"
DUMMY_NOTE = b"HARMLESS DUMMY SAMPLE FOR loriel-phish-analyzer TESTS. NOT A PROGRAM.\n"


def b64(data: bytes) -> str:
    text = base64.b64encode(data).decode("ascii")
    return "\n".join(text[i : i + 76] for i in range(0, len(text), 76))


def encoded(text: str) -> str:
    return Header(text, "utf-8").encode()


def dummy_zip() -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        info = zipfile.ZipInfo("fatura_detay.pdf.scr", date_time=(2026, 12, 15, 9, 0, 0))
        archive.writestr(info, DUMMY_NOTE)
    return buffer.getvalue()


NEWSLETTER = """Return-Path: <bounce+weekly@mail.example.com>
Received: from mx1.example.org (mx1.example.org [198.51.100.10])
	by inbox.example.org (Postfix) with LMTP id 4F2A1C0;
	Mon, 14 Dec 2026 08:00:07 +0300
Received: from mail.example.com (mail.example.com [192.0.2.25])
	by mx1.example.org (Postfix) with ESMTPS id 9C3B2D1
	for <reader@example.org>; Mon, 14 Dec 2026 08:00:05 +0300
Authentication-Results: mx1.example.org;
	spf=pass smtp.mailfrom=bounce+weekly@mail.example.com;
	dkim=pass header.d=example.com header.s=news;
	dmarc=pass (p=quarantine) header.from=example.com
From: Example Weekly <weekly@example.com>
To: reader@example.org
Subject: Example Weekly #42: five habits for cleaner Python
Date: Mon, 14 Dec 2026 08:00:00 +0300
Message-ID: <20261214080000.42.weekly@mail.example.com>
List-Unsubscribe: <https://www.example.com/newsletter/leave?u=r42>
MIME-Version: 1.0
Content-Type: multipart/alternative; boundary="weekly-42"

--weekly-42
Content-Type: text/plain; charset="utf-8"
Content-Transfer-Encoding: 7bit

Example Weekly #42

This week: five habits for cleaner Python, a short note on type hints
and a reader question about virtual environments.

Read the full post: https://www.example.com/blog/cleaner-python

See you next Monday.
Leave the list any time: https://www.example.com/newsletter/leave?u=r42

--weekly-42
Content-Type: text/html; charset="utf-8"
Content-Transfer-Encoding: 7bit

<html><body style="font-family: sans-serif">
<h1>Example Weekly #42</h1>
<p>This week: five habits for cleaner Python, a short note on type hints
and a reader question about virtual environments.</p>
<p><a href="https://www.example.com/blog/cleaner-python">Read the full post</a></p>
<p>See you next Monday.</p>
<p style="font-size:12px"><a href="https://www.example.com/newsletter/leave?u=r42">Leave the list</a></p>
</body></html>

--weekly-42--
"""

CREDENTIAL_PHISH = f"""Return-Path: <bounce@mailer.example.org>
Received: from mx1.example.org (mx1.example.org [198.51.100.10])
	by inbox.example.org (Postfix) with LMTP id 7A11F02;
	Tue, 15 Dec 2026 03:14:52 +0300
Received: from mailer.example.org (unknown [203.0.113.45])
	by mx1.example.org (Postfix) with ESMTP id 5D0E9A7
	for <ayse.demir@example.org>; Tue, 15 Dec 2026 03:14:49 +0300
Authentication-Results: mx1.example.org;
	spf=softfail smtp.mailfrom=bounce@mailer.example.org;
	dkim=none;
	dmarc=fail (p=none) header.from=akbank-guvenlik.example.net
From: {encoded("Akbank Güvenlik")} <guvenlik@akbank-guvenlik.example.net>
To: ayse.demir@example.org
Subject: {encoded("Hesabınız geçici olarak askıya alındı")}
Date: Tue, 15 Dec 2026 03:14:40 +0300
Message-ID: <a81f7c2e9d@mailer.example.org>
X-Mailer: PHPMailer 6.9.1 (https://github.com/PHPMailer/PHPMailer)
MIME-Version: 1.0
Content-Type: multipart/alternative; boundary="b1_secure"

--b1_secure
Content-Type: text/plain; charset="utf-8"
Content-Transfer-Encoding: 8bit

Sayın müşterimiz,

Hesabınızda olağandışı bir giriş tespit edildi. 24 saat içinde hesabınızı
doğrulamazsanız internet bankacılığı erişiminiz askıya alınacaktır.

Doğrulama: https://www.akbank.com/giris

Akbank Güvenlik Ekibi

--b1_secure
Content-Type: text/html; charset="utf-8"
Content-Transfer-Encoding: 8bit

<html><body>
<p>Sayın müşterimiz,</p>
<p>Hesabınızda <b>olağandışı bir giriş</b> tespit edildi. 24 saat içinde hesabınızı
doğrulamazsanız internet bankacılığı erişiminiz askıya alınacaktır.</p>
<p><a href="http://secure.akbannk.example.net/giris/dogrula?ref=8812">https://www.akbank.com/giris</a></p>
<span style="display:none">kargo takip bilgilendirme kampanya</span>
<p>Akbank Güvenlik Ekibi</p>
</body></html>

--b1_secure--
"""

INVOICE = f"""Return-Path: <muhasebe@example.com>
Received: from mx1.example.org (mx1.example.org [198.51.100.10])
	by inbox.example.org (Postfix) with LMTP id 1B7C440;
	Wed, 16 Dec 2026 10:02:31 +0300
Received: from smtp.example.com (smtp.example.com [192.0.2.80])
	by mx1.example.org (Postfix) with ESMTPS id 66A1E09
	for <finans@example.org>; Wed, 16 Dec 2026 10:02:28 +0300
Authentication-Results: mx1.example.org;
	spf=pass smtp.mailfrom=muhasebe@example.com;
	dkim=none;
	dmarc=none header.from=example.com
From: Muhasebe <muhasebe@example.com>
To: finans@example.org
Subject: {encoded("Aralık 2026 faturanız ektedir")}
Date: Wed, 16 Dec 2026 10:02:20 +0300
Message-ID: <inv-2026-1187@example.com>
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="inv-mixed"

--inv-mixed
Content-Type: text/plain; charset="utf-8"
Content-Transfer-Encoding: 8bit

Merhaba,

Aralık ayına ait faturanız ektedir. Ödeme gecikmesi durumunda
hizmetiniz durdurulacaktır. Detaylar ikinci ekte yer almaktadır.

İyi çalışmalar
Muhasebe

--inv-mixed
Content-Type: application/pdf; name="Fatura_2026-1187.pdf.exe"
Content-Disposition: attachment; filename="Fatura_2026-1187.pdf.exe"
Content-Transfer-Encoding: base64

{b64(b"MZ" + bytes(62) + DUMMY_NOTE)}

--inv-mixed
Content-Type: application/zip; name="Fatura_detay.zip"
Content-Disposition: attachment; filename="Fatura_detay.zip"
Content-Transfer-Encoding: base64

{b64(dummy_zip())}

--inv-mixed--
"""

BEC = """Return-Path: <mehmet.yilmaz.ceo@example.net>
Received: from mx1.example.org (mx1.example.org [198.51.100.10])
	by inbox.example.org (Postfix) with LMTP id 0C9D311;
	Thu, 17 Dec 2026 16:41:12 +0300
Received: from out.example.net (out.example.net [198.51.100.77])
	by mx1.example.org (Postfix) with ESMTPS id 3E2F8B5
	for <ayse.kaya@example.com>; Thu, 17 Dec 2026 16:41:09 +0300
Authentication-Results: mx1.example.org;
	spf=softfail smtp.mailfrom=mehmet.yilmaz.ceo@example.net;
	dkim=none;
	dmarc=fail (p=reject) header.from=example.com
From: Mehmet Yilmaz <mehmet.yilmaz@example.com>
Reply-To: Mehmet Yilmaz <mehmet.yilmaz.ceo@example.net>
To: ayse.kaya@example.com
Subject: Acil odeme
Date: Thu, 17 Dec 2026 16:41:00 +0300
Message-ID: <CAF8r2x0w1@out.example.net>
MIME-Version: 1.0
Content-Type: text/plain; charset="utf-8"
Content-Transfer-Encoding: 8bit

Ayşe merhaba,

Şu an toplantıdayım, telefonla ulaşamazsın. Bugün acil olarak yeni
tedarikçiye havale yapmamız gerekiyor. IBAN aşağıda:

TR00 0000 0000 0000 0000 0000 00
Alıcı: Example Danismanlik Ltd.
Tutar: 184.500 TL

İşlem bitince dekontu bu adrese gönder. Konuyu şimdilik gizli tutun lütfen.

Mehmet
Sent from my phone
"""

HOMOGRAPH_HOST = "p\u0430ypal".encode("idna").decode("ascii") + ".example.com"

HOMOGRAPH = f"""Return-Path: <service@notify.example.com>
Received: from mx1.example.org (mx1.example.org [198.51.100.10])
	by inbox.example.org (Postfix) with LMTP id 9E0A7C2;
	Fri, 18 Dec 2026 21:05:44 +0300
Received: from notify.example.com (notify.example.com [203.0.113.200])
	by mx1.example.org (Postfix) with ESMTPS id 2B6D1F4
	for <can.ozturk@example.org>; Fri, 18 Dec 2026 21:05:41 +0300
Authentication-Results: mx1.example.org;
	spf=pass smtp.mailfrom=service@notify.example.com;
	dkim=pass header.d=notify.example.com header.s=s1;
	dmarc=pass header.from=notify.example.com
From: PayPal <service@notify.example.com>
To: can.ozturk@example.org
Subject: Action needed: confirm your account details
Date: Fri, 18 Dec 2026 21:05:30 +0300
Message-ID: <n-77120@notify.example.com>
MIME-Version: 1.0
Content-Type: multipart/alternative; boundary="pp-alt"

--pp-alt
Content-Type: text/plain; charset="utf-8"
Content-Transfer-Encoding: 7bit

Hello,

We noticed unusual activity on your account. Please confirm your identity
within 24 hours to keep full access.

https://{HOMOGRAPH_HOST}/signin

--pp-alt
Content-Type: text/html; charset="utf-8"
Content-Transfer-Encoding: 7bit

<html><body>
<p>Hello,</p>
<p>We noticed unusual activity on your account. Please confirm your identity
within 24 hours to keep full access.</p>
<p><a href="https://{HOMOGRAPH_HOST}/signin">Log in to PayPal</a></p>
</body></html>

--pp-alt--
"""

SAMPLES = {
    "benign_newsletter.eml": NEWSLETTER,
    "credential_phish_lookalike.eml": CREDENTIAL_PHISH,
    "fake_invoice_double_ext.eml": INVOICE,
    "bec_reply_to.eml": BEC,
    "idn_homograph.eml": HOMOGRAPH,
}


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    for name, body in SAMPLES.items():
        (OUT / name).write_text(body, encoding="utf-8", newline="\n")
        print(f"wrote {OUT / name}")


if __name__ == "__main__":
    main()
