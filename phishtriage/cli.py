"""Command-line interface: `phishtriage analyze <file-or-folder>`."""
from __future__ import annotations

import json
import time
from dataclasses import asdict
from pathlib import Path

import typer
from dotenv import load_dotenv

from . import __version__
from .checks import auth_results, check_content, check_sender
from .enrich import Enricher, lookup_findings
from .extract import defang, extract_iocs
from .parser import parse_eml
from .report import build_context, render_html, render_md
from .scoring import score

app = typer.Typer(add_completion=False, help="Automated phishing email triage for SOC analysts.")


@app.callback()
def main() -> None:
    """PhishTriage: analyse suspicious .eml files."""


@app.command()
def version() -> None:
    """Print the version."""
    typer.echo(f"PhishTriage {__version__}")


def triage(path: Path, enricher: Enricher | None) -> dict:
    """Run the whole pipeline on one email and return everything as a dict."""
    return triage_parsed(parse_eml(path), enricher)


def triage_parsed(pe, enricher: Enricher | None) -> dict:
    iocs = extract_iocs(pe)
    auth = auth_results(pe)
    lookups = enricher.enrich(iocs) if enricher else []
    findings = sorted(check_sender(pe, iocs) + check_content(pe, iocs) + lookup_findings(lookups),
                      key=lambda x: -x.weight)
    return {"pe": pe, "iocs": iocs, "auth": auth, "lookups": lookups,
            "findings": findings, "verdict": score(findings)}


def _print(path: Path, r: dict, verbose: bool) -> None:
    pe, v = r["pe"], r["verdict"]
    typer.echo("=" * 70)
    typer.echo(f"File      : {path.name}")
    typer.echo(f"Subject   : {pe.subject}")
    typer.echo(f"From      : {pe.from_name} <{defang(pe.from_addr)}>")
    typer.echo(f"Verdict   : {v.label.upper()}  score {v.score}/100  ({v.category})")
    if v.techniques:
        typer.echo(f"ATT&CK    : {', '.join(v.techniques)}")
    if verbose:
        typer.echo("Auth      : " + (", ".join(f"{k}={x}" for k, x in r["auth"].items()) or "none recorded"))
        for lk in r["lookups"]:
            typer.echo(f"  lookup  {lk.source:10} {lk.kind:6} {defang(lk.ioc)[:55]} -> {lk.summary}")
    for fd in r["findings"]:
        tag = f" [{fd.mitre}]" if fd.mitre else ""
        typer.echo(f"  {fd.severity.upper():6} +{fd.weight:<3} {fd.title}{tag}")
        if verbose:
            typer.echo(f"               {fd.detail}")


def _write(path: Path, r: dict, out_dir: Path, formats: set[str]) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    written = []
    data = {"email": asdict(r["pe"]), "iocs": asdict(r["iocs"]), "auth": r["auth"],
            "lookups": [lk.__dict__ for lk in r["lookups"]],
            "findings": [asdict(f) | {"mitre_name": f.mitre_name} for f in r["findings"]],
            "verdict": asdict(r["verdict"])}
    data["email"].pop("html_body")
    p = out_dir / f"{path.stem}.json"
    p.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    written.append(p)
    ctx = build_context(r["pe"], r["iocs"], r["auth"], r["lookups"], r["findings"], r["verdict"])
    if "html" in formats:
        p = out_dir / f"{path.stem}.html"
        p.write_text(render_html(ctx), encoding="utf-8")
        written.append(p)
    if "md" in formats:
        p = out_dir / f"{path.stem}.md"
        p.write_text(render_md(ctx), encoding="utf-8")
        written.append(p)
    return written


@app.command()
def analyze(
    target: Path = typer.Argument(..., exists=True, help="A .eml file or a folder of .eml files"),
    out_dir: Path = typer.Option(Path("reports"), "--out", help="Where to write reports"),
    fmt: str = typer.Option("html", "--format", help="Extra report formats: html, md, or html,md (JSON is always written)"),
    offline: bool = typer.Option(False, "--offline", help="No threat-intel lookups (nothing leaves this machine)"),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Show evidence and lookup details"),
) -> None:
    """Analyse one email or every .eml file in a folder."""
    files = sorted(target.glob("*.eml")) if target.is_dir() else [target]
    if not files:
        raise typer.BadParameter(f"no .eml files in {target}")
    formats = {x.strip() for x in fmt.split(",") if x.strip()}
    enricher = None
    if not offline:
        load_dotenv()
        enricher = Enricher.from_env()
        if not (enricher.vt_key or enricher.abuse_key or enricher.urlhaus_key):
            typer.echo("No API keys found in .env; running offline. See .env.example.")
            enricher = None

    rows = []
    for f in files:
        t0 = time.perf_counter()
        r = triage(f, enricher)
        secs = time.perf_counter() - t0
        _print(f, r, verbose)
        for note in (enricher.notes if enricher else []):
            typer.echo(f"  note: {note}")
        if enricher:
            enricher.notes.clear()
        out = _write(f, r, out_dir, formats)
        typer.echo("Report    : " + "  ".join(str(p) for p in out))
        rows.append((f.name, r["verdict"].label, r["verdict"].score, len(r["findings"]), secs))

    if len(rows) > 1:
        typer.echo("=" * 70)
        typer.echo(f"{'File':40} {'Verdict':11} {'Score':>5} {'Finds':>5} {'Secs':>6}")
        for name, label, sc, n, secs in rows:
            typer.echo(f"{name[:40]:40} {label:11} {sc:>5} {n:>5} {secs:>6.1f}")


if __name__ == "__main__":
    app()
