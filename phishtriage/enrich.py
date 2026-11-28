"""Step 4: threat-intelligence lookups (VirusTotal, AbuseIPDB, URLhaus).

Privacy and safety rules:
- Lookups only. Nothing is ever submitted or uploaded: files are looked up by
  their SHA-256 hash, URLs by their identifier, so a sensitive document never
  leaves the machine.
- Results are cached on disk (default 24 h) so each IOC costs one query.
- Free API tiers are rate limited; VirusTotal free allows about 4 requests per
  minute, so the client waits between VirusTotal calls.
"""
from __future__ import annotations

import base64
import ipaddress
import json
import os
import time
from dataclasses import dataclass, field
from pathlib import Path

import httpx

from .extract import IOCs, defang
from .findings import Finding

# Documentation-only networks (RFC 5737). Looking them up wastes quota.
_DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
_DOC_DOMAINS = (".example", ".test", ".invalid", "example.com", "example.org", "example.net")


def _is_doc_ip(ip: str) -> bool:
    try:
        return any(ipaddress.ip_address(ip) in n for n in _DOC_NETS)
    except ValueError:
        return False


def _is_doc_domain(d: str) -> bool:
    return d == "example" or d.endswith(_DOC_DOMAINS)


def _skip_host(host: str) -> bool:
    """Hosts not worth a lookup: documentation ranges and big well-known providers
    (gmail.com, paypal.com...). Their reputation says nothing about this email."""
    from .brands import BRANDS, FREEMAIL
    from .extract import registered_domain
    if _is_doc_ip(host) or _is_doc_domain(host):
        return True
    reg = registered_domain(host)
    return reg in FREEMAIL or any(reg in real for real in BRANDS.values())


class Cache:
    def __init__(self, path: Path, ttl_s: int = 24 * 3600):
        self.path, self.ttl = path, ttl_s
        try:
            self.data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            self.data = {}

    def get(self, key: str):
        hit = self.data.get(key)
        if hit and time.time() - hit["t"] < self.ttl:
            return hit["v"]
        return None

    def put(self, key: str, value) -> None:
        self.data[key] = {"t": time.time(), "v": value}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(self.data, indent=1), encoding="utf-8")


@dataclass
class Lookup:
    source: str      # virustotal | abuseipdb | urlhaus
    kind: str        # url | domain | ip | file
    ioc: str
    found: bool
    summary: str     # one line for the report
    raw: dict = field(default_factory=dict)  # the numbers the verdict is based on


class Enricher:
    def __init__(self, vt_key: str = "", abuse_key: str = "", urlhaus_key: str = "",
                 cache: Cache | None = None, client: httpx.Client | None = None,
                 vt_interval_s: float = 15.0):
        self.vt_key, self.abuse_key, self.urlhaus_key = vt_key, abuse_key, urlhaus_key
        self.cache = cache or Cache(Path(".cache/enrich.json"))
        self.client = client or httpx.Client(timeout=20)
        self.vt_interval = vt_interval_s
        self._vt_last = 0.0
        self.notes: list[str] = []

    @classmethod
    def from_env(cls, **kw) -> "Enricher":
        return cls(os.getenv("VT_API_KEY", ""), os.getenv("ABUSEIPDB_API_KEY", ""),
                   os.getenv("URLHAUS_AUTH_KEY", ""), **kw)

    # ---------- VirusTotal ----------
    def _vt(self, kind: str, ioc: str) -> Lookup | None:
        if not self.vt_key:
            return None
        key = f"vt:{kind}:{ioc}"
        cached = self.cache.get(key)
        if cached is not None:
            return Lookup(**cached)
        if kind == "url":
            ident = base64.urlsafe_b64encode(ioc.encode()).decode().strip("=")
            path = f"urls/{ident}"
        else:
            path = {"domain": "domains", "ip": "ip_addresses", "file": "files"}[kind] + f"/{ioc}"
        wait = self.vt_interval - (time.monotonic() - self._vt_last)
        if wait > 0:
            time.sleep(wait)
        r = self.client.get(f"https://www.virustotal.com/api/v3/{path}", headers={"x-apikey": self.vt_key})
        self._vt_last = time.monotonic()
        if r.status_code == 404:
            lk = Lookup("virustotal", kind, ioc, False, "not known to VirusTotal")
        elif r.status_code == 429:
            self.notes.append("VirusTotal quota reached; remaining lookups skipped")
            self.vt_key = ""
            return None
        else:
            r.raise_for_status()
            st = r.json()["data"]["attributes"].get("last_analysis_stats", {})
            mal, sus = st.get("malicious", 0), st.get("suspicious", 0)
            total = sum(st.values()) or 0
            lk = Lookup("virustotal", kind, ioc, True,
                        f"{mal} malicious, {sus} suspicious of {total} engines",
                        {"malicious": mal, "suspicious": sus, "total": total})
        self.cache.put(key, lk.__dict__)
        return lk

    # ---------- AbuseIPDB ----------
    def _abuseipdb(self, ip: str) -> Lookup | None:
        if not self.abuse_key:
            return None
        key = f"abuseipdb:{ip}"
        cached = self.cache.get(key)
        if cached is not None:
            return Lookup(**cached)
        r = self.client.get("https://api.abuseipdb.com/api/v2/check",
                            params={"ipAddress": ip, "maxAgeInDays": 90},
                            headers={"Key": self.abuse_key, "Accept": "application/json"})
        r.raise_for_status()
        d = r.json()["data"]
        score = d.get("abuseConfidenceScore", 0)
        lk = Lookup("abuseipdb", "ip", ip, True,
                    f"abuse confidence {score}%, {d.get('totalReports', 0)} reports, "
                    f"{d.get('countryCode') or '?'} / {d.get('isp') or '?'}",
                    {"score": score, "reports": d.get("totalReports", 0)})
        self.cache.put(key, lk.__dict__)
        return lk

    # ---------- URLhaus ----------
    def _urlhaus(self, url: str) -> Lookup | None:
        if not self.urlhaus_key:
            return None
        key = f"urlhaus:{url}"
        cached = self.cache.get(key)
        if cached is not None:
            return Lookup(**cached)
        r = self.client.post("https://urlhaus-api.abuse.ch/v1/url/", data={"url": url},
                             headers={"Auth-Key": self.urlhaus_key})
        r.raise_for_status()
        d = r.json()
        if d.get("query_status") == "ok":
            lk = Lookup("urlhaus", "url", url, True,
                        f"listed as {d.get('threat') or 'malware'} ({d.get('url_status')})",
                        {"status": d.get("url_status"), "threat": d.get("threat")})
        else:
            lk = Lookup("urlhaus", "url", url, False, "not listed")
        self.cache.put(key, lk.__dict__)
        return lk

    # ---------- all IOCs of one email ----------
    def enrich(self, iocs: IOCs, max_vt: int = 8) -> list[Lookup]:
        out: list[Lookup] = []
        vt_jobs = ([("file", h) for h in iocs.sha256]
                   + [("url", u) for u in iocs.urls]
                   + [("ip", i) for i in iocs.ips if not _is_doc_ip(i)]
                   + [("domain", d) for d in iocs.domains if not _skip_host(d)])
        vt_jobs = [(k, v) for k, v in vt_jobs if not (k == "url" and _skip_host(_host(v)))]
        if len(vt_jobs) > max_vt:
            self.notes.append(f"{len(vt_jobs) - max_vt} VirusTotal lookups skipped (limit {max_vt} per email)")
        for kind, ioc in vt_jobs[:max_vt]:
            lk = self._vt(kind, ioc)
            if lk:
                out.append(lk)
        for ip in iocs.ips:
            if not _is_doc_ip(ip) and (lk := self._abuseipdb(ip)):
                out.append(lk)
        for url in iocs.urls:
            if not _skip_host(_host(url)) and (lk := self._urlhaus(url)):
                out.append(lk)
        return out


def _host(url: str) -> str:
    from .extract import host_of
    return host_of(url)


def lookup_findings(lookups: list[Lookup]) -> list[Finding]:
    """Turn lookup results into scored findings."""
    f: list[Finding] = []
    mitre = {"url": "T1566.002", "file": "T1566.001", "domain": "T1566.002", "ip": ""}
    for lk in lookups:
        if lk.source == "virustotal" and lk.found:
            mal = lk.raw.get("malicious", 0)
            if mal >= 5:
                f.append(Finding("VT_MALICIOUS", "high", 35, f"VirusTotal: {lk.kind} flagged by {mal} engines",
                                 f"{defang(lk.ioc)}: {lk.summary}", mitre[lk.kind]))
            elif mal >= 1:
                f.append(Finding("VT_SUSPICIOUS", "medium", 15, f"VirusTotal: {lk.kind} flagged by {mal} engine(s)",
                                 f"{defang(lk.ioc)}: {lk.summary}", mitre[lk.kind]))
        elif lk.source == "abuseipdb":
            score = lk.raw.get("score", 0)
            if score >= 75:
                f.append(Finding("ABUSEIPDB_HIGH", "high", 25, "IP widely reported for abuse",
                                 f"{defang(lk.ioc)}: {lk.summary}"))
            elif score >= 25:
                f.append(Finding("ABUSEIPDB_MEDIUM", "medium", 10, "IP reported for abuse",
                                 f"{defang(lk.ioc)}: {lk.summary}"))
        elif lk.source == "urlhaus" and lk.found:
            f.append(Finding("URLHAUS_LISTED", "high", 35, "URL listed by URLhaus as malware distribution",
                             f"{defang(lk.ioc)}: {lk.summary}", "T1566.002"))
    return f
