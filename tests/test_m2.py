from pathlib import Path

from phishtriage.brands import lookalike
from phishtriage.checks import auth_results, check_content, check_sender
from phishtriage.extract import extract_iocs
from phishtriage.parser import parse_eml

S = Path(__file__).resolve().parent.parent / "samples"


def codes(name: str) -> set[str]:
    pe = parse_eml(S / name)
    iocs = extract_iocs(pe)
    return {f.code for f in check_sender(pe, iocs) + check_content(pe, iocs)}


def test_auth_results_parsed():
    auth = auth_results(parse_eml(S / "02_credential_phish.eml"))
    assert auth["spf"] == "fail" and auth["dmarc"] == "fail" and auth["dkim"] == "none"
    assert auth["dmarc_policy"] == "reject"


def test_legit_email_is_clean():
    assert codes("01_legit_newsletter.eml") == set()


def test_credential_phish_findings():
    c = codes("02_credential_phish.eml")
    assert {"DMARC_FAIL", "SPF_FAIL", "DISPLAY_NAME_SPOOF", "REPLYTO_FREEMAIL",
            "LOOKALIKE_DOMAIN", "LINK_TEXT_MISMATCH", "URL_IP_HOST"} <= c


def test_attachment_phish_findings():
    c = codes("03_malicious_attachment.eml")
    assert {"DMARC_FAIL", "SPF_SOFTFAIL", "DKIM_FAIL", "DISPLAY_NAME_SPOOF",
            "LOOKALIKE_DOMAIN", "ATTACH_DISGUISED_EXE"} <= c


def test_lookalike_domains():
    assert lookalike("paypa1-secure.com") == ("paypal", "combo")
    assert lookalike("rnicrosoft.com") == ("microsoft", "homoglyph")
    assert lookalike("g00gle.com") == ("google", "homoglyph")
    assert lookalike("paypai.com") == ("paypal", "typo")
    assert lookalike("dhl-delivery-notice.com") == ("dhl", "combo")
    # genuine and unrelated domains must not be flagged
    assert lookalike("paypal.com") is None
    assert lookalike("pineapple.com") is None
    assert lookalike("example-shop.com") is None
    assert lookalike("vietcombank.com.vn") is None
