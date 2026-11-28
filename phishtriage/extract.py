"""Step 3: pull indicators of compromise (IOCs) out of a parsed email.

IOCs collected: URLs (from text and HTML), domains, public IP addresses from
the Received chain and URLs, and attachment hashes. Links whose visible text
names a different site than the real target are flagged, a classic phishing
trick.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urlsplit

from .parser import ParsedEmail

URL_RE = re.compile(r"""(?i)\b(?:https?|hxxps?)://[^\s<>"'`)\]]+""")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
DOMAIN_TEXT_RE = re.compile(r"(?i)^(?:https?://)?(?:www\.)?([a-z0-9-]+(?:\.[a-z0-9-]+)+)(?:[/:?#].*)?$")

# Private and special ranges are not useful IOCs (RFC 1918, loopback, ...).
_NOT_IOC = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
)]


def _is_ioc_ip(text: str) -> bool:
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return False
    return not any(ip in net for net in _NOT_IOC)


def _clean_url(url: str) -> str:
    return url.rstrip(".,;:!?'\"")


def host_of(url: str) -> str:
    try:
        host = urlsplit(url if "://" in url else "http://" + url).hostname or ""
    except ValueError:
        return ""
    return host.lower().rstrip(".")


def registered_domain(host: str) -> str:
    """Rough 'site' of a host: last two labels (last three for e.g. co.uk, com.vn).

    Good enough for comparing links; a full Public Suffix List is a later upgrade.
    """
    parts = host.split(".")
    if len(parts) >= 3 and parts[-2] in {"co", "com", "net", "org", "edu", "gov", "ac"} and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


class _LinkCollector(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[dict] = []   # {"href":..., "text":...}
        self.other_urls: list[str] = []
        self.free_text: list[str] = []   # visible text outside <a> tags
        self._href: str | None = None
        self._text: list[str] = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "a" and a.get("href"):
            self._href, self._text = a["href"], []
        for key in ("src", "action"):
            if a.get(key, "").lower().startswith(("http://", "https://")):
                self.other_urls.append(a[key])

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)
        else:
            self.free_text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.links.append({"href": self._href.strip(), "text": " ".join("".join(self._text).split())})
            self._href = None


@dataclass
class IOCs:
    urls: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    ips: list[str] = field(default_factory=list)
    sha256: list[str] = field(default_factory=list)
    link_mismatches: list[dict] = field(default_factory=list)


def _add(lst: list[str], item: str) -> None:
    if item and item not in lst:
        lst.append(item)


def extract_iocs(pe: ParsedEmail) -> IOCs:
    iocs = IOCs()

    for m in URL_RE.finditer(pe.text_body):
        _add(iocs.urls, _clean_url(m.group(0)))

    if pe.html_body:
        lc = _LinkCollector()
        lc.feed(pe.html_body)
        for link in lc.links:
            href = link["href"]
            if href.lower().startswith(("http://", "https://")):
                _add(iocs.urls, _clean_url(href))
                m = DOMAIN_TEXT_RE.match(link["text"])
                if m:
                    shown, real = m.group(1).lower(), host_of(href)
                    if real and registered_domain(shown) != registered_domain(real):
                        iocs.link_mismatches.append({"shown": link["text"], "real": href})
        for u in lc.other_urls:
            _add(iocs.urls, _clean_url(u))
        # Only scan text outside links: the visible text of a link is the decoy
        # (e.g. "https://www.paypal.com"), not where the victim is sent.
        for m in URL_RE.finditer(" ".join(lc.free_text)):
            _add(iocs.urls, _clean_url(m.group(0)))

    for url in iocs.urls:
        host = host_of(url)
        if _is_ioc_ip(host):
            _add(iocs.ips, host)
        elif host:
            _add(iocs.domains, host)

    for addr in (pe.from_addr, pe.reply_to, pe.return_path):
        if "@" in addr:
            _add(iocs.domains, addr.rsplit("@", 1)[1])

    for hop in pe.received:
        for ip in IPV4_RE.findall(hop):
            if _is_ioc_ip(ip):
                _add(iocs.ips, ip)

    for att in pe.attachments:
        _add(iocs.sha256, att.sha256)

    return iocs


def defang(ioc: str) -> str:
    """Make an IOC unclickable for reports: http -> hxxp, '.' -> '[.]', '@' -> '[@]'."""
    out = re.sub(r"(?i)^http", "hxxp", ioc)
    if "://" in out:
        scheme, rest = out.split("://", 1)
        host, sep, tail = rest.partition("/")
        return f"{scheme}://{host.replace('.', '[.]')}{sep}{tail}"
    return out.replace(".", "[.]").replace("@", "[@]")
