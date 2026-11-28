"""M3 tests use a fake HTTP transport: no real API calls, no keys needed."""
import base64
import json

import httpx

from phishtriage.enrich import Cache, Enricher, lookup_findings
from phishtriage.extract import IOCs

URL = "http://paypa1-secure.com/signin/verify.php?id=8812"
HASH = "0" * 64
IP = "45.9.148.10"


def fake_api(request: httpx.Request) -> httpx.Response:
    host, path = request.url.host, request.url.path
    if host == "www.virustotal.com":
        assert request.headers["x-apikey"] == "vt-test"
        if path.endswith(HASH):
            return httpx.Response(404)
        ident = base64.urlsafe_b64encode(URL.encode()).decode().strip("=")
        if path == f"/api/v3/urls/{ident}":
            stats = {"malicious": 9, "suspicious": 1, "harmless": 60, "undetected": 20}
        else:
            stats = {"malicious": 0, "suspicious": 0, "harmless": 70, "undetected": 20}
        return httpx.Response(200, json={"data": {"attributes": {"last_analysis_stats": stats}}})
    if host == "api.abuseipdb.com":
        return httpx.Response(200, json={"data": {"abuseConfidenceScore": 100, "totalReports": 412,
                                                  "countryCode": "NL", "isp": "Example Hosting"}})
    if host == "urlhaus-api.abuse.ch":
        return httpx.Response(200, json={"query_status": "no_results"})
    return httpx.Response(500)


def make(tmp_path, calls):
    def handler(req):
        calls.append(req.url.host)
        return fake_api(req)
    return Enricher("vt-test", "abuse-test", "uh-test", cache=Cache(tmp_path / "c.json"),
                    client=httpx.Client(transport=httpx.MockTransport(handler)), vt_interval_s=0)


def test_enrich_and_findings(tmp_path):
    calls = []
    iocs = IOCs(urls=[URL], domains=["paypa1-secure.com"], ips=[IP, "203.0.113.45"], sha256=[HASH])
    looks = make(tmp_path, calls).enrich(iocs)
    by = {(l.source, l.kind): l for l in looks}
    assert by[("virustotal", "url")].raw["malicious"] == 9
    assert by[("virustotal", "file")].found is False          # 404 = unknown hash
    assert by[("abuseipdb", "ip")].raw["score"] == 100
    assert all(l.ioc != "203.0.113.45" for l in looks)       # documentation IP not looked up
    codes = {f.code for f in lookup_findings(looks)}
    assert {"VT_MALICIOUS", "ABUSEIPDB_HIGH"} <= codes
    assert "URLHAUS_LISTED" not in codes


def test_cache_prevents_second_query(tmp_path):
    calls = []
    iocs = IOCs(urls=[URL])
    make(tmp_path, calls).enrich(iocs)
    n = len(calls)
    make(tmp_path, calls).enrich(iocs)                       # new client, same cache file
    assert len(calls) == n
    assert json.loads((tmp_path / "c.json").read_text())


def test_skips_documentation_and_wellknown_hosts(tmp_path):
    calls = []
    iocs = IOCs(urls=["http://203.0.113.45/track.gif", "https://www.paypal.com/signin"],
                domains=["gmail.com", "paypal.com", "mail.example.com"], ips=["198.51.100.20"])
    assert make(tmp_path, calls).enrich(iocs) == [] and calls == []


def test_no_keys_means_no_calls(tmp_path):
    calls = []
    e = Enricher(cache=Cache(tmp_path / "c.json"),
                 client=httpx.Client(transport=httpx.MockTransport(lambda r: calls.append(1))))
    assert e.enrich(IOCs(urls=[URL], ips=[IP])) == [] and calls == []
