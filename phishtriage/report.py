"""Step 6: analyst reports (self-contained HTML and Markdown for a ticket)."""
from __future__ import annotations

from datetime import datetime, timezone

from jinja2 import Environment

from . import __version__
from .extract import defang
from .findings import MITRE


def mitre_url(tid: str) -> str:
    return "https://attack.mitre.org/techniques/" + tid.replace(".", "/") + "/"


def build_context(pe, iocs, auth, lookups, findings, verdict) -> dict:
    return {
        "pe": pe, "iocs": iocs, "auth": auth, "lookups": lookups,
        "findings": findings, "v": verdict, "MITRE": MITRE,
        "version": __version__,
        "generated": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
    }


_env = Environment(autoescape=True, trim_blocks=True, lstrip_blocks=True)
_env.filters["defang"] = defang
_env.filters["mitre_url"] = mitre_url

HTML = _env.from_string("""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>PhishTriage report: {{ pe.subject }}</title>
<style>
:root{--bg:#f6f7f9;--card:#fff;--ink:#1d2330;--muted:#5d6676;--line:#e2e5ea;
--high:#c62828;--med:#b26a00;--low:#4a6b8a;--ok:#2e7d32}
@media (prefers-color-scheme:dark){:root{--bg:#14171c;--card:#1d2128;--ink:#e6e9ee;--muted:#9aa3b2;--line:#2c323b}}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,Segoe UI,Roboto,sans-serif}
main{max-width:980px;margin:0 auto;padding:24px 16px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:18px 20px;margin-bottom:16px}
h1{font-size:20px;margin:0 0 4px}h2{font-size:16px;margin:0 0 12px}
.muted{color:var(--muted)}
.banner{display:flex;gap:20px;align-items:center;flex-wrap:wrap}
.score{font-size:40px;font-weight:700}
.label{font-size:22px;font-weight:700}
.Malicious{color:var(--high)}.Suspicious{color:var(--med)}.Clean{color:var(--ok)}
table{width:100%;border-collapse:collapse;font-size:14px}
th,td{text-align:left;padding:7px 8px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--muted);font-weight:600}
code{font-family:ui-monospace,Consolas,monospace;font-size:13px;word-break:break-all}
.sev{font-weight:700;font-size:12px;letter-spacing:.04em}
.sev.high{color:var(--high)}.sev.medium{color:var(--med)}.sev.low{color:var(--low)}
.pass{color:var(--ok)}.fail{color:var(--high)}
ol{margin:0;padding-left:20px}li{margin:4px 0}
a{color:inherit}
</style></head><body><main>

<div class="card banner">
  <div><div class="score {{ v.label }}">{{ v.score }}<span class="muted" style="font-size:16px">/100</span></div></div>
  <div>
    <div class="label {{ v.label }}">{{ v.label }}</div>
    <div class="muted">{{ v.category }}</div>
  </div>
  <div style="margin-left:auto" class="muted">
    {% for t in v.techniques %}<a href="{{ t|mitre_url }}">{{ t }}</a>{% if not loop.last %} · {% endif %}{% endfor %}
  </div>
</div>

<div class="card">
  <h1>{{ pe.subject or "(no subject)" }}</h1>
  <table>
    <tr><th style="width:140px">From</th><td>{{ pe.from_name }} &lt;<code>{{ pe.from_addr|defang }}</code>&gt;</td></tr>
    {% if pe.reply_to %}<tr><th>Reply-To</th><td><code>{{ pe.reply_to|defang }}</code></td></tr>{% endif %}
    {% if pe.return_path %}<tr><th>Return-Path</th><td><code>{{ pe.return_path|defang }}</code></td></tr>{% endif %}
    <tr><th>Date</th><td>{{ pe.date }}</td></tr>
    <tr><th>Message-ID</th><td><code>{{ pe.message_id }}</code></td></tr>
    <tr><th>Authentication</th><td>
      {% for k in ["spf","dkim","dmarc"] %}{% set r = auth.get(k, "n/a") %}
      {{ k.upper() }} <b class="{{ 'pass' if r == 'pass' else 'fail' }}">{{ r }}</b>{% if not loop.last %} &nbsp; {% endif %}
      {% endfor %}{% if auth.get("dmarc_policy") %} <span class="muted">(DMARC policy p={{ auth.dmarc_policy }})</span>{% endif %}
    </td></tr>
  </table>
</div>

<div class="card">
  <h2>Findings ({{ findings|length }})</h2>
  {% if findings %}
  <table><tr><th>Severity</th><th>Points</th><th>Finding</th><th>ATT&amp;CK</th></tr>
  {% for f in findings %}
    <tr><td class="sev {{ f.severity }}">{{ f.severity.upper() }}</td><td>+{{ f.weight }}</td>
    <td><b>{{ f.title }}</b><br><span class="muted">{{ f.detail }}</span></td>
    <td>{% if f.mitre %}<a href="{{ f.mitre|mitre_url }}">{{ f.mitre }}</a><br><span class="muted">{{ MITRE[f.mitre] }}</span>{% endif %}</td></tr>
  {% endfor %}</table>
  {% else %}<p class="muted">No suspicious signs found.</p>{% endif %}
</div>

<div class="card">
  <h2>Recommended actions</h2>
  <ol>{% for a in v.actions %}<li>{{ a }}</li>{% endfor %}</ol>
</div>

<div class="card">
  <h2>Indicators of compromise (defanged)</h2>
  <table><tr><th style="width:120px">Type</th><th>Value</th></tr>
  {% for u in iocs.urls %}<tr><td>URL</td><td><code>{{ u|defang }}</code></td></tr>{% endfor %}
  {% for d in iocs.domains %}<tr><td>Domain</td><td><code>{{ d|defang }}</code></td></tr>{% endfor %}
  {% for i in iocs.ips %}<tr><td>IP</td><td><code>{{ i|defang }}</code></td></tr>{% endfor %}
  {% for a in pe.attachments %}<tr><td>Attachment</td><td>{{ a.filename }} ({{ a.size }} B, real type: {{ a.magic }})<br><code>SHA-256 {{ a.sha256 }}</code></td></tr>{% endfor %}
  </table>
</div>

<div class="card">
  <h2>Threat-intelligence lookups</h2>
  {% if lookups %}
  <table><tr><th>Source</th><th>Type</th><th>Indicator</th><th>Result</th></tr>
  {% for l in lookups %}<tr><td>{{ l.source }}</td><td>{{ l.kind }}</td><td><code>{{ l.ioc|defang }}</code></td><td>{{ l.summary }}</td></tr>{% endfor %}
  </table>
  {% else %}<p class="muted">No lookups (offline mode or no API keys).</p>{% endif %}
</div>

<p class="muted" style="font-size:13px">Generated by PhishTriage {{ version }} on {{ generated }}.
Score and verdict come from rule-based heuristics and support, not replace, analyst judgement.
Lookups use hashes and identifiers only; no file or email content was uploaded.</p>
</main></body></html>
""")

# Markdown is plain text for a ticket: no HTML escaping.
_md_env = Environment(autoescape=False, trim_blocks=True, lstrip_blocks=True)
_md_env.filters["defang"] = defang

MD = _md_env.from_string("""# Phishing triage: {{ v.label }} ({{ v.score }}/100)

**Type:** {{ v.category }}
**ATT&CK:** {{ v.techniques|join(", ") or "none" }}

| Field | Value |
|---|---|
| Subject | {{ pe.subject }} |
| From | {{ pe.from_name }} <`{{ pe.from_addr|defang }}`> |
{% if pe.reply_to %}| Reply-To | `{{ pe.reply_to|defang }}` |
{% endif %}| Date | {{ pe.date }} |
| Message-ID | `{{ pe.message_id }}` |
| SPF / DKIM / DMARC | {{ auth.get("spf","n/a") }} / {{ auth.get("dkim","n/a") }} / {{ auth.get("dmarc","n/a") }} |

## Findings
{% for f in findings %}
- **{{ f.severity.upper() }} +{{ f.weight }}** {{ f.title }}{% if f.mitre %} ({{ f.mitre }}){% endif %}: {{ f.detail }}
{% else %}
- None
{% endfor %}

## Recommended actions
{% for a in v.actions %}
{{ loop.index }}. {{ a }}
{% endfor %}

## IOCs (defanged)
{% for u in iocs.urls %}
- URL `{{ u|defang }}`
{% endfor %}
{% for d in iocs.domains %}
- Domain `{{ d|defang }}`
{% endfor %}
{% for i in iocs.ips %}
- IP `{{ i|defang }}`
{% endfor %}
{% for a in pe.attachments %}
- File {{ a.filename }} SHA-256 `{{ a.sha256 }}`
{% endfor %}

_PhishTriage {{ version }}, {{ generated }}_
""", )


def render_html(ctx: dict) -> str:
    return HTML.render(**ctx)


def render_md(ctx: dict) -> str:
    return MD.render(**ctx)
