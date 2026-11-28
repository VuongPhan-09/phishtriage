from phishtriage.checks import _hosted_on, check_content
from phishtriage.extract import IOCs
from phishtriage.parser import Attachment, ParsedEmail


def codes(pe, iocs=None):
    return {f.code for f in check_content(pe, iocs or IOCs())}


def test_html_attachment():
    pe = ParsedEmail(path="x", attachments=[Attachment("Remittance.shtml", "text/html", 900, "a" * 64, "b" * 32, "HTML document")])
    assert "ATTACH_HTML" in codes(pe)


def test_abused_hosting_suffix_match():
    assert _hosted_on("bafy123.ipfs.dweb.link") == "dweb.link"
    assert _hosted_on("pub-9f.r2.dev") == "r2.dev"
    assert _hosted_on("storage.googleapis.com") == "storage.googleapis.com"
    assert _hosted_on("www.google.com") == ""
    assert _hosted_on("notr2.dev.example.com") == ""


def test_recipient_in_subject_and_tld():
    pe = ParsedEmail(path="x", subject="Password Expired - monkey.org", to=["jose@monkey.org"])
    iocs = IOCs(urls=["https://login.example.best/x"], domains=["login.example.best"])
    c = codes(pe, iocs)
    assert {"RECIPIENT_IN_SUBJECT", "ABUSED_TLD", "URGENCY_LANGUAGE"} <= c


def test_plain_subject_is_quiet():
    pe = ParsedEmail(path="x", subject="Minutes from Tuesday", to=["team@example.org"])
    assert codes(pe) == set()
