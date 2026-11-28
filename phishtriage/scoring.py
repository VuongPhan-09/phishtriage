"""Step 5: turn findings into a score, a verdict, a phishing type and response actions.

The weights and thresholds are hand-set heuristics, chosen so that one strong
signal or several medium ones are needed for a Malicious verdict. They are
evaluated on labelled samples (see README) and are not a trained model.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .findings import Finding

# Chosen on the 2024 Nazario corpus + SpamAssassin easy_ham (threshold sweep in
# docs/EVALUATION.md), then frozen before testing on the 2025 corpus.
MALICIOUS_AT = 40
SUSPICIOUS_AT = 15

# One of these alone is enough evidence for a Malicious verdict.
DECISIVE = {"ATTACH_DISGUISED_EXE", "ATTACH_EXECUTABLE", "VT_MALICIOUS", "URLHAUS_LISTED"}


@dataclass
class Verdict:
    score: int
    label: str                 # Clean | Suspicious | Malicious
    category: str              # what kind of phishing, if any
    techniques: list[str]      # MITRE ATT&CK ids, most severe first
    actions: list[str] = field(default_factory=list)


def _category(codes: set[str]) -> str:
    if codes & {"ATTACH_DISGUISED_EXE", "ATTACH_EXECUTABLE", "ATTACH_MACRO", "ATTACH_TYPE_MISMATCH"}:
        return "Malware delivery (attachment)"
    if codes & {"LINK_TEXT_MISMATCH", "URLHAUS_LISTED", "URL_IP_HOST"} or \
            ("LOOKALIKE_DOMAIN" in codes and "DISPLAY_NAME_SPOOF" in codes):
        return "Credential phishing (link)"
    if codes & {"REPLYTO_FREEMAIL", "REPLYTO_MISMATCH"} and "URGENCY_LANGUAGE" in codes:
        return "Business email compromise / reply scam"
    if codes & {"DISPLAY_NAME_SPOOF", "LOOKALIKE_DOMAIN", "DMARC_FAIL"}:
        return "Sender impersonation"
    return "None identified"


def _actions(label: str, codes: set[str]) -> list[str]:
    if label == "Clean":
        return ["Close as false positive and thank the reporter.",
                "No blocking needed; keep the report for tuning."]
    acts = ["Search all mailboxes for this message (same Message-ID, sender or subject) and remove it.",
            "Block the sender address and any look-alike domains at the mail gateway."]
    if codes & {"LINK_TEXT_MISMATCH", "URL_IP_HOST", "VT_MALICIOUS", "VT_SUSPICIOUS", "URLHAUS_LISTED"}:
        acts.append("Block the listed URLs and domains on the web proxy / DNS filter.")
        acts.append("Check proxy logs for users who opened the links; for each one, reset the password, "
                    "revoke active sessions and review sign-in logs.")
    if any(c.startswith("ATTACH") for c in codes):
        acts.append("Block the attachment SHA-256 on the EDR / anti-malware platform.")
        acts.append("Find hosts where the attachment was opened; isolate them and run a full EDR scan.")
    if codes & {"REPLYTO_FREEMAIL", "REPLYTO_MISMATCH"}:
        acts.append("Check sent items for replies to the Reply-To address (possible data or payment leak).")
    if label == "Suspicious":
        acts.insert(0, "Analyst review required before blocking: confirm with the reporter and the claimed sender.")
    acts.append("Notify the reporter and send a short awareness note to affected users.")
    return acts


def score(findings: list[Finding]) -> Verdict:
    codes = {f.code for f in findings}
    total = min(100, sum(f.weight for f in findings))
    if total >= MALICIOUS_AT or codes & DECISIVE:
        label = "Malicious"
    elif total >= SUSPICIOUS_AT:
        label = "Suspicious"
    else:
        label = "Clean"
    techniques: list[str] = []
    for f in sorted(findings, key=lambda x: -x.weight):
        if f.mitre and f.mitre not in techniques:
            techniques.append(f.mitre)
    category = _category(codes) if label != "Clean" else "None identified"
    return Verdict(total, label, category, techniques, _actions(label, codes))
