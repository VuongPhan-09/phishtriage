"""A Finding is one suspicious sign, with a weight for scoring and a MITRE ATT&CK id."""
from __future__ import annotations

from dataclasses import dataclass

# MITRE ATT&CK techniques used by the checks
MITRE = {
    "T1566.001": "Phishing: Spearphishing Attachment",
    "T1566.002": "Phishing: Spearphishing Link",
    "T1656": "Impersonation",
    "T1583.001": "Acquire Infrastructure: Domains",
}


@dataclass
class Finding:
    code: str          # short stable id, e.g. "DMARC_FAIL"
    severity: str      # low | medium | high
    weight: int        # points added to the risk score
    title: str        # one line for the analyst
    detail: str        # the evidence
    mitre: str = ""    # ATT&CK technique id, if any

    @property
    def mitre_name(self) -> str:
        return MITRE.get(self.mitre, "")
