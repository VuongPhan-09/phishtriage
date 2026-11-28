"""Evaluate PhishTriage offline on public labelled corpora.

Phishing : Jose Nazario phishing corpus, year 2024 (mbox), CC BY 4.0
           https://monkey.org/~jose/phishing/
Legit    : SpamAssassin public corpus, 20030228_easy_ham (one email per file)
           https://spamassassin.apache.org/old/publiccorpus/

Run offline only: thousands of lookups would exceed free API quotas, and the
point is to measure the local rules. Writes reports/eval.md and reports/eval.csv.

Usage: python scripts/evaluate.py [--phish PATH] [--ham DIR]
"""
from __future__ import annotations

import argparse
import csv
import mailbox
import time
from collections import Counter
from pathlib import Path

from phishtriage.cli import triage_parsed
from phishtriage.parser import parse_bytes


def iter_mbox(path: Path):
    for i, msg in enumerate(mailbox.mbox(str(path), create=False)):
        yield f"{path.name}#{i}", msg.as_bytes()


def iter_dir(path: Path):
    for f in sorted(path.iterdir()):
        if f.is_file() and not f.name.startswith("cmds"):
            yield f.name, f.read_bytes()


def run(label: str, items, rows, errors):
    for name, raw in items:
        t0 = time.perf_counter()
        try:
            r = triage_parsed(parse_bytes(raw, name), enricher=None)
        except Exception as exc:  # a corpus email the parser cannot handle
            errors.append((label, name, repr(exc)[:120]))
            continue
        v = r["verdict"]
        rows.append({"truth": label, "id": name, "verdict": v.label, "score": v.score,
                     "category": v.category, "codes": " ".join(f.code for f in r["findings"]),
                     "ms": round((time.perf_counter() - t0) * 1000, 2)})


def pct(a: int, b: int) -> str:
    return f"{100 * a / b:.1f}%" if b else "n/a"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--phish", type=Path, default=Path("datasets/raw/phishing-2024.mbox"))
    ap.add_argument("--ham", type=Path, default=Path("datasets/easy_ham"))
    ap.add_argument("--out", type=Path, default=Path("reports"))
    a = ap.parse_args()

    rows, errors = [], []
    run("phish", iter_mbox(a.phish), rows, errors)
    run("ham", iter_dir(a.ham), rows, errors)

    a.out.mkdir(exist_ok=True)
    with (a.out / "eval.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)

    P = [r for r in rows if r["truth"] == "phish"]
    H = [r for r in rows if r["truth"] == "ham"]
    cnt = lambda rs, lab: sum(r["verdict"] == lab for r in rs)
    p_mal, p_sus, p_cln = cnt(P, "Malicious"), cnt(P, "Suspicious"), cnt(P, "Clean")
    h_mal, h_sus, h_cln = cnt(H, "Malicious"), cnt(H, "Suspicious"), cnt(H, "Clean")

    code_p = Counter(c for r in P for c in r["codes"].split())
    code_h = Counter(c for r in H for c in r["codes"].split())
    ms = sorted(r["ms"] for r in rows)

    lines = [
        "# PhishTriage offline evaluation", "",
        f"Phishing emails: {len(P)} ({a.phish.name}); legitimate emails: {len(H)} ({a.ham.name}); "
        f"parse errors: {len(errors)}", "",
        "| Truth | Malicious | Suspicious | Clean |", "|---|---|---|---|",
        f"| Phishing ({len(P)}) | {p_mal} ({pct(p_mal, len(P))}) | {p_sus} ({pct(p_sus, len(P))}) | {p_cln} ({pct(p_cln, len(P))}) |",
        f"| Legitimate ({len(H)}) | {h_mal} ({pct(h_mal, len(H))}) | {h_sus} ({pct(h_sus, len(H))}) | {h_cln} ({pct(h_cln, len(H))}) |",
        "",
        f"- Detection rate, Malicious only: {pct(p_mal, len(P))}; Malicious or Suspicious: {pct(p_mal + p_sus, len(P))}",
        f"- False-positive rate, Malicious only: {pct(h_mal, len(H))}; Malicious or Suspicious: {pct(h_mal + h_sus, len(H))}",
        f"- Local analysis time per email: median {ms[len(ms)//2]:.1f} ms, max {ms[-1]:.1f} ms (offline, no API waits)",
        "", "## How often each rule fired", "",
        "| Rule | Phishing | Legitimate |", "|---|---|---|",
    ]
    for code in sorted(set(code_p) | set(code_h), key=lambda c: -(code_p[c] + code_h[c])):
        lines.append(f"| {code} | {code_p[code]} ({pct(code_p[code], len(P))}) | {code_h[code]} ({pct(code_h[code], len(H))}) |")
    if errors:
        lines += ["", "## Parse errors", ""] + [f"- {l} {n}: {e}" for l, n, e in errors[:20]]
    (a.out / "eval.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
