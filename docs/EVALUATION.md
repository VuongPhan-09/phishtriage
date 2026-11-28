# Evaluation

All numbers below are produced by `scripts/evaluate.py` in **offline** mode
(rules only, no threat-intelligence lookups), so they measure what the tool
detects on its own, without help from VirusTotal, AbuseIPDB or URLhaus.

## Data

| Set | Source | Emails | Role |
|---|---|---|---|
| Phishing 2024 | Jose Nazario phishing corpus, `phishing-2024` ([monkey.org/~jose/phishing](https://monkey.org/~jose/phishing/), CC BY 4.0) | 403 | development: rules and thresholds were tuned on it |
| Phishing 2025 | same corpus, `phishing-2025` | 481 | held-out test: not opened until the rules were frozen |
| Legitimate | SpamAssassin public corpus, `20030228_easy_ham` ([spamassassin.apache.org](https://spamassassin.apache.org/old/publiccorpus/)) | 2,500 | false-positive check |

The datasets are not redistributed in this repository.

## Method

1. **Baseline.** The first rule set (milestone M4) was run on Phishing 2024
   and the legitimate set.
2. **Error analysis on 2024 only.** The missed phishing emails were read to find
   what the rules did not cover. Rules that fired more often on legitimate mail
   than on phishing were down-weighted.
3. **Threshold choice on 2024 only.** A threshold sweep (below) set
   Suspicious at 15 points and Malicious at 40.
4. **Freeze, then test.** The SHA-256 of every rule file was recorded in
   `docs/frozen_rules.sha256` before Phishing 2025 was evaluated once.

## Results

Detection = phishing emails labelled Malicious or Suspicious.
False positives = legitimate emails labelled Malicious or Suspicious.

| Stage | Data | Detection | of which Malicious | False positives |
|---|---|---|---|---|
| Baseline (M4 rules) | Phishing 2024 | 21.6% | 1.7% | 18.0% |
| Tuned | Phishing 2024 (dev) | 57.8% | 11.4% | 0.8% |
| **Frozen rules** | **Phishing 2025 (held-out)** | **52.8%** | **8.9%** | **0.8%** |

Local analysis takes about 1.6 ms per email (median), excluding API waits.

### Threshold sweep (Phishing 2024 and legitimate set)

| Suspicious threshold | Detection | False positives |
|---|---|---|
| 8 | 72.7% | 3.64% |
| 10 | 65.5% | 1.72% |
| **15 (chosen)** | **57.8%** | **0.80%** |
| 20 | 48.1% | 0.52% |
| 25 | 39.0% | 0.52% |

### What changed after the error analysis

| Change | Why (evidence from Phishing 2024) |
|---|---|
| New rule: HTML/SVG attachment | 24 missed emails carried an `.html`/`.shtml` attachment, a local fake login page |
| New rule: link to abused free hosting | Missed emails linked to `ipfs.io`, `r2.dev`, `glitch.me` and similar hosts with clean parent domains |
| New rule: recipient's mailbox in the subject | e.g. "Your account jose@monkey.org password expire today" |
| New rule: abused top-level domains | `.best`, `.shop` and similar in missed emails |
| Wider urgency wording, weight 5 to 8 | fired on 12.7% of phishing and 2.3% of legitimate mail |
| `RETURNPATH_MISMATCH` and `AUTH_MISSING` no longer scored | fired on 61.8% and 100% of legitimate mail (mailing lists, pre-DMARC era) |
| `REPLYTO_MISMATCH` weight 15 to 5 | fired on 19.6% of legitimate mail versus 9.7% of phishing |

## Limitations

- **Half of the phishing is still missed offline.** Many 2024 and 2025 emails
  pass SPF, DKIM and DMARC and link to reputable services (shared Google
  documents, DocuSign). Header and URL rules cannot separate these from real
  notifications; content or page analysis would be needed.
- **The legitimate set is old (2002) and mostly mailing-list traffic.** It has
  no SPF/DKIM/DMARC results, so the false-positive rate on modern business
  mail is unknown and may be higher. The same legitimate set was used during
  tuning, so its false-positive rate is not a held-out figure.
- **One phishing source.** Both phishing sets come from one researcher's
  mailbox, so the attacks are those that reached that mailbox.
- **Heuristic weights.** Scores are hand-set rule weights, not a trained
  model or calibrated probabilities.
