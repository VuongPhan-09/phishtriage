"""Step 1: read a .eml file and split it into headers, bodies and attachments.

The attachment bytes are only hashed and inspected; they are never written to
disk or executed.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr
from pathlib import Path

# First bytes ("magic numbers") of common file types. Phishing often hides an
# executable behind a harmless-looking name such as "invoice.pdf".
MAGIC = [
    (b"MZ", "Windows executable (PE)"),
    (b"\x7fELF", "Linux executable (ELF)"),
    (b"%PDF", "PDF document"),
    (b"PK\x03\x04", "ZIP archive (also .docx/.xlsx)"),
    (b"\xd0\xcf\x11\xe0", "Legacy Office document (OLE)"),
    (b"Rar!", "RAR archive"),
    (b"7z\xbc\xaf", "7-Zip archive"),
    (b"\x1f\x8b", "GZIP archive"),
    (b"{\\rtf", "RTF document"),
    (b"\x89PNG", "PNG image"),
    (b"\xff\xd8\xff", "JPEG image"),
]


def detect_magic(data: bytes) -> str:
    for sig, name in MAGIC:
        if data.startswith(sig):
            return name
    head = data[:512].lstrip().lower()
    if head.startswith((b"<!doctype html", b"<html")):
        return "HTML document"
    return "unknown"


@dataclass
class Attachment:
    filename: str
    content_type: str
    size: int
    sha256: str
    md5: str
    magic: str


@dataclass
class ParsedEmail:
    path: str
    subject: str = ""
    date: str = ""
    from_name: str = ""
    from_addr: str = ""
    reply_to: str = ""
    return_path: str = ""
    to: list[str] = field(default_factory=list)
    message_id: str = ""
    received: list[str] = field(default_factory=list)
    auth_results: list[str] = field(default_factory=list)
    text_body: str = ""
    html_body: str = ""
    attachments: list[Attachment] = field(default_factory=list)


def _part_text(part: EmailMessage) -> str:
    try:
        return part.get_content()
    except (LookupError, UnicodeDecodeError, AssertionError):
        payload = part.get_payload(decode=True) or b""
        return payload.decode("utf-8", errors="replace")


def parse_eml(path: str | Path) -> ParsedEmail:
    path = Path(path)
    return parse_bytes(path.read_bytes(), str(path))


def parse_bytes(raw: bytes, label: str = "") -> ParsedEmail:
    msg: EmailMessage = BytesParser(policy=policy.default).parsebytes(raw)
    path = label

    from_name, from_addr = parseaddr(str(msg.get("From", "")))
    _, reply_to = parseaddr(str(msg.get("Reply-To", "")))
    _, return_path = parseaddr(str(msg.get("Return-Path", "")))

    pe = ParsedEmail(
        path=str(path),
        subject=str(msg.get("Subject", "")),
        date=str(msg.get("Date", "")),
        from_name=from_name,
        from_addr=from_addr.lower(),
        reply_to=reply_to.lower(),
        return_path=return_path.lower(),
        to=[a for _, a in getaddresses([str(v) for v in msg.get_all("To", [])])],
        message_id=str(msg.get("Message-ID", "")),
        received=[str(v) for v in msg.get_all("Received", [])],
        auth_results=[str(v) for v in msg.get_all("Authentication-Results", [])],
    )

    texts, htmls = [], []
    for part in msg.walk():
        if part.is_multipart():
            continue
        filename = part.get_filename()
        if filename or part.get_content_disposition() == "attachment":
            data = part.get_payload(decode=True) or b""
            pe.attachments.append(
                Attachment(
                    filename=filename or "(no name)",
                    content_type=part.get_content_type(),
                    size=len(data),
                    sha256=hashlib.sha256(data).hexdigest(),
                    md5=hashlib.md5(data).hexdigest(),
                    magic=detect_magic(data),
                )
            )
        elif part.get_content_type() == "text/plain":
            texts.append(_part_text(part))
        elif part.get_content_type() == "text/html":
            htmls.append(_part_text(part))

    pe.text_body = "\n".join(texts)
    pe.html_body = "\n".join(htmls)
    return pe
