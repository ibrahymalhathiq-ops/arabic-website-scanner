#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""فاحص أمان المواقع بالعربية - ترويسات الأمان وشهادة HTTPS ودرجة أمان."""
import ssl, socket, sys, datetime
import urllib.request
from urllib.parse import urlparse

HEADERS = {
 "Strict-Transport-Security": "يجبر المتصفح على الاتصال المشفر دائمًا",
 "Content-Security-Policy": "يمنع حقن أكواد خبيثة في الصفحات",
 "X-Frame-Options": "يمنع تضمين الموقع داخل صفحات احتيالية",
 "X-Content-Type-Options": "يمنع المتصفح من تخمين نوع الملفات خطأ",
 "Referrer-Policy": "يتحكم بما يتسرب من معلومات التصفح",
}

def scan(url):
    if "://" not in url: url = "https://" + url
    host = urlparse(url).hostname
    print(f"=== فحص أمان الموقع: {host} ===")
    score = 0
    # شهادة HTTPS
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=5) as s:
            with ctx.wrap_socket(s, server_hostname=host) as ss:
                cert = ss.getpeercert()
        exp = datetime.datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
        days = (exp - datetime.datetime.utcnow()).days
        print(f"شهادة HTTPS: صالحة، تنتهي بعد {days} يومًا")
        score += 3 if days > 14 else 1
        if days <= 14: print(" تحذير: الشهادة قريبة من الانتهاء، جددها الآن.")
    except Exception as e:
        print(f"شهادة HTTPS: مشكلة! {e}")
    # ترويسات الأمان
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "ArabicWebsiteScanner/1.0"})
        with urllib.request.urlopen(req, timeout=8) as r:
            headers = {k.lower(): v for k, v in r.headers.items()}
        print("\nترويسات الأمان:")
        for h, why in HEADERS.items():
            if h.lower() in headers:
                print(f" [موجودة] {h} - {why}"); score += 1
            else:
                print(f" [مفقودة] {h} - {why}، يُنصح بإضافتها")
        if "server" in headers:
            print(f"\nملاحظة: الموقع يكشف نوع خادمه ({headers['server']})، يُفضل إخفاؤه.")
    except Exception as e:
        print(f"تعذر جلب الموقع: {e}")
    total = 3 + len(HEADERS)
    pct = round(score / total * 100)
    level = "ممتاز" if pct >= 80 else "جيد" if pct >= 55 else "ضعيف يحتاج تحسينًا"
    print(f"\nدرجة الأمان: {score}/{total} ({pct}%) - {level}")

if __name__ == "__main__":
    scan(sys.argv[1] if len(sys.argv) > 1 else input("أدخل رابط الموقع: ").strip())
