"""Step 2: rule checks on the sender (headers) and on the content (links, attachments).

Each check returns Finding objects. Weights are first estimates and are tuned
later against labelled samples; they are not a statistical model.
"""
from __future__ import annotations

import re
from pathlib import PurePath

from .brands import BRANDS, FREEMAIL, lookalike
from .extract import IOCs, _is_ioc_ip, defang, host_of, registered_domain
from .findings import Finding
from .parser import ParsedEmail

_AUTH_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.I)
_POLICY_RE = re.compile(r"\bp=([a-z]+)", re.I)


def auth_results(pe: ParsedEmail) -> dict[str, str]:
    """SPF/DKIM/DMARC verdicts from the TOP Authentication-Results header.

    The top header is added by our own receiving server; lower ones could have
    been written by the sender and are not trusted.
    """
    if not pe.auth_results:
        return {}
    res: dict[str, str] = {}
    for mech, verdict in _AUTH_RE.findall(pe.auth_results[0]):
        res.setdefault(mech.lower(), verdict.lower())
    m = _POLICY_RE.search(pe.auth_results[0])
    if m:
        res["dmarc_policy"] = m.group(1).lower()
    return res


def _domain(addr: str) -> str:
    return addr.rsplit("@", 1)[1] if "@" in addr else ""


def check_sender(pe: ParsedEmail, iocs: IOCs) -> list[Finding]:
    f: list[Finding] = []
    auth = auth_results(pe)

    if not auth:
        f.append(Finding("AUTH_MISSING", "low", 5, "No SPF/DKIM/DMARC results",
                         "The receiving server did not record authentication results; the sender cannot be verified."))
    else:
        dmarc, spf, dkim = auth.get("dmarc"), auth.get("spf"), auth.get("dkim")
        if dmarc == "fail":
            pol = auth.get("dmarc_policy", "?")
            what = {"reject": "tells receivers to reject it",
                    "quarantine": "tells receivers to quarantine it",
                    "none": "only monitors, so nothing blocked it"}.get(pol, "is unknown")
            f.append(Finding("DMARC_FAIL", "high", 25, "DMARC failed",
                             f"The message failed the From domain's DMARC check; the domain's policy (p={pol}) {what}.",
                             "T1656"))
        if spf == "fail":
            f.append(Finding("SPF_FAIL", "medium", 15, "SPF failed",
                             "The sending server is not authorised to send for this domain."))
        elif spf == "softfail":
            f.append(Finding("SPF_SOFTFAIL", "low", 8, "SPF soft-failed",
                             "The sending server is probably not authorised for this domain."))
        if dkim == "fail":
            f.append(Finding("DKIM_FAIL", "medium", 10, "DKIM signature invalid",
                             "The message was altered or the signature is forged."))
        elif dkim in (None, "none"):
            f.append(Finding("DKIM_NONE", "low", 5, "No DKIM signature",
                             "The message is not signed by the sending domain."))

    from_reg = registered_domain(_domain(pe.from_addr))
    name = pe.from_name.lower()

    # Display name claims a brand, but the address is not the brand's domain
    for brand, real in BRANDS.items():
        if re.search(rf"\b{re.escape(brand)}\b", name) and from_reg not in real:
            sev = ("high", 30) if from_reg in FREEMAIL else ("high", 25)
            f.append(Finding("DISPLAY_NAME_SPOOF", sev[0], sev[1], f"Display name impersonates {brand}",
                             f"Shown as '{pe.from_name}' but sent from {defang(pe.from_addr)}.", "T1656"))
            break

    # Replies go somewhere else than the sender
    if pe.reply_to:
        rt_reg = registered_domain(_domain(pe.reply_to))
        if rt_reg and rt_reg != from_reg:
            if rt_reg in FREEMAIL:
                f.append(Finding("REPLYTO_FREEMAIL", "high", 20, "Reply-To points to a free webmail account",
                                 f"Replies go to {defang(pe.reply_to)}, not to {defang(from_reg)}.", "T1656"))
            else:
                f.append(Finding("REPLYTO_MISMATCH", "medium", 15, "Reply-To differs from sender",
                                 f"Replies go to {defang(pe.reply_to)}, not to {defang(from_reg)}."))

    # Bulk mail services legitimately use their own bounce domain, so this is low weight
    if pe.return_path:
        rp_reg = registered_domain(_domain(pe.return_path))
        if rp_reg and rp_reg != from_reg:
            f.append(Finding("RETURNPATH_MISMATCH", "low", 5, "Return-Path differs from sender",
                             f"Bounces go to {defang(rp_reg)}, From is {defang(from_reg)}."))

    # Look-alike domains anywhere in the email (sender or links)
    seen: set[str] = set()
    for host in [_domain(pe.from_addr), _domain(pe.reply_to), *iocs.domains]:
        reg = registered_domain(host) if host else ""
        if not reg or reg in seen:
            continue
        seen.add(reg)
        hit = lookalike(reg)
        if hit:
            brand, kind = hit
            f.append(Finding("LOOKALIKE_DOMAIN", "high", 25, f"Look-alike domain of {brand} ({kind})",
                             f"{defang(reg)} imitates {brand}.", "T1583.001"))
    return f


# Extensions that run code when double-clicked on Windows
_EXEC_EXT = {".exe", ".scr", ".com", ".pif", ".bat", ".cmd", ".js", ".jse", ".vbs", ".vbe",
             ".wsf", ".hta", ".ps1", ".lnk", ".msi", ".jar", ".iso", ".img"}
_EXPECTED = {".pdf": "PDF document", ".docx": "ZIP archive (also .docx/.xlsx)",
             ".xlsx": "ZIP archive (also .docx/.xlsx)", ".zip": "ZIP archive (also .docx/.xlsx)",
             ".doc": "Legacy Office document (OLE)", ".xls": "Legacy Office document (OLE)",
             ".png": "PNG image", ".jpg": "JPEG image", ".jpeg": "JPEG image"}
_MACRO_EXT = {".docm", ".xlsm", ".pptm"}


_URGENCY = re.compile(
    r"\b(urgent|immediately|within 24 hours|within 48 hours|account (?:has been |is )?(?:limited|suspended|locked)"
    r"|verify your (?:identity|account)|unusual (?:activity|sign-in)|password (?:will )?expire"
    r"|wire transfer|gift cards?|overdue|final notice|payment (?:failed|declined))\b", re.I)


def check_content(pe: ParsedEmail, iocs: IOCs) -> list[Finding]:
    f: list[Finding] = []

    text = f"{pe.subject}\n{pe.text_body}\n{re.sub(r'<[^>]+>', ' ', pe.html_body)}"
    hits = sorted({m.group(0).lower() for m in _URGENCY.finditer(text)})
    if hits:
        f.append(Finding("URGENCY_LANGUAGE", "low", 5, "Pressure / urgency wording",
                         "Phrases: " + ", ".join(f"'{h}'" for h in hits[:5])))

    for mm in iocs.link_mismatches:
        f.append(Finding("LINK_TEXT_MISMATCH", "high", 25, "Link text hides the real destination",
                         f"Shows '{mm['shown']}' but opens {defang(mm['real'])}.", "T1566.002"))

    for url in iocs.urls:
        if _is_ioc_ip(host_of(url)):
            f.append(Finding("URL_IP_HOST", "medium", 10, "Link points to a raw IP address",
                             f"{defang(url)}", "T1566.002"))

    for a in pe.attachments:
        suffixes = [s.lower() for s in PurePath(a.filename).suffixes]
        ext = suffixes[-1] if suffixes else ""
        executable_bytes = a.magic.startswith(("Windows executable", "Linux executable"))
        if ext in _EXEC_EXT:
            dbl = " (double extension)" if len(suffixes) > 1 else ""
            f.append(Finding("ATTACH_EXECUTABLE", "high", 40, f"Executable attachment{dbl}",
                             f"{a.filename} can run code when opened.", "T1566.001"))
        elif executable_bytes:
            f.append(Finding("ATTACH_DISGUISED_EXE", "high", 45, "Executable disguised as a document",
                             f"{a.filename} is named {ext or 'without extension'} but its bytes are a {a.magic}.",
                             "T1566.001"))
        elif ext in _EXPECTED and a.magic not in ("unknown", _EXPECTED[ext]):
            f.append(Finding("ATTACH_TYPE_MISMATCH", "medium", 15, "Attachment type does not match its name",
                             f"{a.filename} is named {ext} but its bytes are a {a.magic}.", "T1566.001"))
        if ext in _MACRO_EXT:
            f.append(Finding("ATTACH_MACRO", "medium", 15, "Macro-enabled Office attachment",
                             f"{a.filename} can carry VBA macros.", "T1566.001"))
    return f
