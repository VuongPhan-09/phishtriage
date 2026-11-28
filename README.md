# PhishTriage

Automated triage of reported phishing emails for SOC analysts.

PhishTriage takes a suspicious `.eml` file and does the first fifteen minutes
of a Tier 1 analyst's work in seconds: it checks whether the sender is who it
claims to be, pulls out every indicator of compromise, looks them up in threat
intelligence, scores the risk, maps the evidence to MITRE ATT&CK and writes a
report with concrete response actions.

![HTML report for a credential-phishing email](docs/report.png)

## What it checks

```mermaid
flowchart LR
    A[".eml file"] --> B["Parse<br/>headers, body,<br/>attachments"]
    B --> C["Sender checks<br/>SPF / DKIM / DMARC<br/>spoofing, look-alikes"]
    B --> D["IOC extraction<br/>URLs, domains, IPs,<br/>SHA-256"]
    D --> E["Threat intel<br/>VirusTotal, AbuseIPDB,<br/>URLhaus (cached)"]
    B --> F["Content checks<br/>link mismatch, HTML/EXE<br/>attachments, urgency"]
    C --> G["Score + verdict<br/>MITRE ATT&CK<br/>response actions"]
    E --> G
    F --> G
    G --> H["Reports<br/>HTML, Markdown, JSON"]
```

| Area | Checks |
|---|---|
| Sender authentication | SPF, DKIM and DMARC verdicts from the receiving server's `Authentication-Results` header (only the top header is trusted) |
| Impersonation | brand in the display name but not in the address; `Reply-To` to free webmail; look-alike domains by homoglyph (`rnicrosoft`), typo (`paypai`) or combination (`paypal-secure`) |
| Links | visible text that hides another destination; raw IP links; free hosting abused by phishing kits (IPFS gateways, `r2.dev`, `glitch.me`, ...); abused top-level domains |
| Attachments | executables, executables disguised as documents (checked by file signature, not by name), HTML/SVG attachments that open a fake login page, macro-enabled Office files |
| Social engineering | urgency and account-threat wording; the victim's own mailbox in the subject |
| Threat intelligence | VirusTotal (URL, domain, IP, file hash), AbuseIPDB (IP), URLhaus (URL) |

Every finding carries a severity, a weight and, where it applies, a MITRE ATT&CK
technique: T1566.001 (spearphishing attachment), T1566.002 (spearphishing
link), T1656 (impersonation), T1583.001 (acquire domains).

## Design choices

- **Look up, never upload.** Files are looked up by SHA-256 and URLs by their
  identifier. No attachment or email body leaves the machine, so a
  confidential document is never shared with a public scanner.
- **Free API limits handled.** Results are cached for 24 hours, VirusTotal
  calls are spaced to its free rate limit, and quota errors degrade to a note
  instead of a crash. Documentation addresses and large well-known providers
  (gmail.com, paypal.com, ...) are not looked up.
- **Safe output.** Indicators in reports are defanged (`hxxp://evil[.]com`).
- **Explainable verdicts.** The report lists every finding with its evidence
  and points, and the actions depend on the evidence (block hashes and isolate
  hosts for malware; reset passwords and revoke sessions for credential
  phishing; check sent mail for replies to a hostile `Reply-To`).
- **Offline mode.** `--offline` runs the local rules only, for sensitive mail
  or when no API keys are configured.

![Response actions, defanged IOCs and threat-intel lookups in the report](docs/report_actions.png)

## Evaluation

Measured offline (rules only, no threat-intel lookups) on public corpora.
Rules and thresholds were tuned on the 2024 phishing set, frozen (hashes in
`docs/frozen_rules.sha256`), then run once on the 2025 set.

| Rules | Phishing set | Detected (Malicious or Suspicious) | False positives on 2,500 legitimate emails |
|---|---|---|---|
| First version | 2024 (403 emails) | 21.6% | 18.0% |
| Tuned | 2024 (403 emails, development) | 57.8% | 0.8% |
| **Frozen** | **2025 (481 emails, held out)** | **52.8%** | **0.8%** |

Local analysis takes about 1.6 ms per email (median), excluding API waits.

**What this means.** About half of current phishing is still missed by rules
alone: many messages pass SPF, DKIM and DMARC and link to reputable services
such as shared Google documents. The legitimate set dates from 2002 and was
also used during tuning, so the false-positive rate on modern business mail is
not established. Method, threshold sweep and limitations are in
[docs/EVALUATION.md](docs/EVALUATION.md).

## Install

Python 3.10 or newer.

```bash
git clone https://github.com/VuongPhan-09/phishtriage.git
cd phishtriage
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

Optional threat-intelligence keys (free tiers are enough):

```bash
cp .env.example .env    # then paste your own keys; .env is git-ignored
```

| Variable | Service |
|---|---|
| `VT_API_KEY` | [VirusTotal](https://www.virustotal.com) |
| `ABUSEIPDB_API_KEY` | [AbuseIPDB](https://www.abuseipdb.com) |
| `URLHAUS_AUTH_KEY` | [URLhaus / abuse.ch](https://auth.abuse.ch) |

## Usage

```bash
phishtriage analyze samples/                          # every .eml in a folder
phishtriage analyze suspicious.eml -v                 # one email, with evidence
phishtriage analyze suspicious.eml --format html,md   # also write Markdown for a ticket
phishtriage analyze suspicious.eml --offline          # nothing leaves the machine
```

Example (offline):

```
File      : 02_credential_phish.eml
Subject   : [Action required] Your account has been limited
From      : PayPal Support <security[@]paypa1-secure[.]com>
Verdict   : MALICIOUS  score 100/100  (Credential phishing (link))
ATT&CK    : T1656, T1583.001, T1566.002
  HIGH   +25  DMARC failed [T1656]
  HIGH   +25  Display name impersonates paypal [T1656]
  HIGH   +25  Look-alike domain of paypal (combo) [T1583.001]
  HIGH   +25  Link text hides the real destination [T1566.002]
  HIGH   +20  Reply-To points to a free webmail account [T1656]
  ...
```

Reports are written to `reports/` as HTML, Markdown and JSON. The JSON output
is meant for a SIEM or SOAR pipeline.

To reproduce the evaluation, download the corpora listed in
[docs/EVALUATION.md](docs/EVALUATION.md) into `datasets/` and run
`python scripts/evaluate.py --phish datasets/raw/phishing-2025.mbox`.

## Project layout

```
phishtriage/
  parser.py     read .eml, hash attachments, detect real file type
  extract.py    URLs, domains, IPs, hashes, link mismatches, defanging
  brands.py     impersonated brands, free webmail, look-alike detection
  checks.py     sender and content rules
  enrich.py     VirusTotal, AbuseIPDB, URLhaus with cache and rate limiting
  scoring.py    score, verdict, phishing type, response actions
  report.py     HTML and Markdown reports
  cli.py        command-line interface
samples/        three synthetic emails (documentation IP ranges, harmless bytes)
scripts/        evaluation on public corpora
tests/          22 tests, including mocked API responses
docs/           evaluation report and frozen rule hashes
```

## Limitations and next steps

- Rules miss phishing that abuses legitimate services and passes
  authentication. Next: fetch and analyse the landing page in a sandbox, and
  read text from image-only (QR code) emails.
- Domain grouping uses a short suffix list; a full Public Suffix List would be
  more accurate.
- Weights are hand-set heuristics, not a trained or calibrated model.

## Data credits

- Phishing corpus: Jose Nazario, [monkey.org/~jose/phishing](https://monkey.org/~jose/phishing/), CC BY 4.0.
- Legitimate corpus: Apache SpamAssassin public corpus, `easy_ham`.

The corpora are not included in this repository.

## License

MIT
