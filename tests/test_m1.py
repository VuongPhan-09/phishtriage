from pathlib import Path

from phishtriage.extract import defang, extract_iocs, registered_domain
from phishtriage.parser import detect_magic, parse_eml

S = Path(__file__).resolve().parent.parent / "samples"


def test_parse_credential_phish_headers():
    pe = parse_eml(S / "02_credential_phish.eml")
    assert pe.from_name == "PayPal Support"
    assert pe.from_addr == "security@paypa1-secure.com"
    assert pe.reply_to == "paypal.recovery.team@gmail.com"
    assert len(pe.received) == 2
    assert "spf=fail" in pe.auth_results[0]


def test_link_text_mismatch_detected():
    iocs = extract_iocs(parse_eml(S / "02_credential_phish.eml"))
    assert any("paypa1-secure.com" in m["real"] for m in iocs.link_mismatches)
    assert "203.0.113.45" in iocs.ips          # from Received and the tracking pixel
    assert "127.0.0.1" not in iocs.ips          # loopback is not an IOC
    assert "gmail.com" in iocs.domains          # Reply-To domain
    assert "https://www.paypal.com/signin" not in iocs.urls  # decoy link text is not an IOC


def test_legit_email_has_no_mismatch():
    iocs = extract_iocs(parse_eml(S / "01_legit_newsletter.eml"))
    assert iocs.link_mismatches == []


def test_attachment_real_type_is_executable():
    pe = parse_eml(S / "03_malicious_attachment.eml")
    (att,) = pe.attachments
    assert att.filename.endswith(".pdf")
    assert att.magic == "Windows executable (PE)"
    assert len(att.sha256) == 64


def test_helpers():
    assert detect_magic(b"%PDF-1.7") == "PDF document"
    assert registered_domain("mail.google.com") == "google.com"
    assert registered_domain("shop.example.com.vn") == "example.com.vn"
    assert defang("http://evil.com/a.php") == "hxxp://evil[.]com/a.php"
    assert defang("1.2.3.4") == "1[.]2[.]3[.]4"
