from pathlib import Path

from phishtriage.cli import triage
from phishtriage.findings import Finding
from phishtriage.report import build_context, render_html, render_md
from phishtriage.scoring import score

S = Path(__file__).resolve().parent.parent / "samples"


def run(name):
    return triage(S / name, enricher=None)


def test_verdicts_on_samples():
    assert run("01_legit_newsletter.eml")["verdict"].label == "Clean"
    v2 = run("02_credential_phish.eml")["verdict"]
    assert v2.label == "Malicious" and v2.category == "Credential phishing (link)"
    assert "T1566.002" in v2.techniques
    v3 = run("03_malicious_attachment.eml")["verdict"]
    assert v3.label == "Malicious" and v3.category == "Malware delivery (attachment)"


def test_score_is_capped_and_decisive_rule():
    many = [Finding("X", "high", 40, "t", "d")] * 5
    assert score(many).score == 100
    one = [Finding("URLHAUS_LISTED", "high", 35, "t", "d", "T1566.002")]
    assert score(one).label == "Malicious"          # decisive alone, though only 35 points
    weak = [Finding("DKIM_NONE", "low", 5, "t", "d")]
    assert score(weak).label == "Clean"


def test_actions_match_evidence():
    acts = " ".join(run("03_malicious_attachment.eml")["verdict"].actions)
    assert "SHA-256" in acts and "isolate" in acts
    acts2 = " ".join(run("02_credential_phish.eml")["verdict"].actions)
    assert "reset the password" in acts2 and "Reply-To" in acts2


def test_reports_render_and_are_defanged():
    r = run("02_credential_phish.eml")
    ctx = build_context(r["pe"], r["iocs"], r["auth"], r["lookups"], r["findings"], r["verdict"])
    html, md = render_html(ctx), render_md(ctx)
    assert "Malicious" in html and "attack.mitre.org/techniques/T1566/002/" in html
    assert "paypa1-secure[.]com" in html and "http://paypa1-secure.com" not in html
    assert "<security[@]paypa1-secure[.]com>" in md.replace("`", "")   # no HTML escaping in Markdown
