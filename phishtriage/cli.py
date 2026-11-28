"""Command-line interface: `phishtriage analyze <file-or-folder>`."""
from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path

import typer

from . import __version__
from dotenv import load_dotenv

from .checks import auth_results, check_content, check_sender
from .enrich import Enricher, lookup_findings
from .extract import defang, extract_iocs
from .parser import parse_eml

app = typer.Typer(add_completion=False, help="Automated phishing email triage for SOC analysts.")


@app.callback()
def main() -> None:
    """PhishTriage: analyse suspicious .eml files."""


@app.command()
def version() -> None:
    """Print the version."""
    typer.echo(f"PhishTriage {__version__}")


def _analyze_one(path: Path, out_dir: Path, enricher: Enricher | None) -> None:
    pe = parse_eml(path)
    iocs = extract_iocs(pe)

    typer.echo("=" * 70)
    typer.echo(f"File      : {path.name}")
    typer.echo(f"Subject   : {pe.subject}")
    typer.echo(f"From      : {pe.from_name} <{defang(pe.from_addr)}>")
    if pe.reply_to:
        typer.echo(f"Reply-To  : {defang(pe.reply_to)}")
    typer.echo(f"Hops      : {len(pe.received)} Received headers")
    typer.echo(f"URLs      : {len(iocs.urls)}   Domains: {len(iocs.domains)}   "
               f"IPs: {len(iocs.ips)}   Attachments: {len(pe.attachments)}")
    for u in iocs.urls:
        typer.echo(f"  url     {defang(u)}")
    for ip in iocs.ips:
        typer.echo(f"  ip      {defang(ip)}")
    for mm in iocs.link_mismatches:
        typer.echo(f"  [!] link text '{mm['shown']}' really goes to {defang(mm['real'])}")
    for a in pe.attachments:
        typer.echo(f"  file    {a.filename} ({a.size} B) real type: {a.magic}")
        typer.echo(f"          sha256 {a.sha256}")

    auth = auth_results(pe)
    typer.echo("Auth      : " + (", ".join(f"{k}={v}" for k, v in auth.items()) or "none recorded"))
    lookups = enricher.enrich(iocs) if enricher else []
    if enricher:
        typer.echo(f"Lookups   : {len(lookups)}")
        for lk in lookups:
            typer.echo(f"  {lk.source:10} {lk.kind:6} {defang(lk.ioc)[:60]}  ->  {lk.summary}")
        for note in enricher.notes:
            typer.echo(f"  note: {note}")
        enricher.notes.clear()
    else:
        typer.echo("Lookups   : skipped (--offline)")
    findings = sorted(check_sender(pe, iocs) + check_content(pe, iocs) + lookup_findings(lookups),
                      key=lambda x: -x.weight)
    typer.echo(f"Findings  : {len(findings)}")
    for fd in findings:
        tag = f" [{fd.mitre}]" if fd.mitre else ""
        typer.echo(f"  {fd.severity.upper():6} +{fd.weight:<3} {fd.title}{tag}")
        typer.echo(f"               {fd.detail}")

    out_dir.mkdir(parents=True, exist_ok=True)
    report = {"email": asdict(pe), "iocs": asdict(iocs), "auth": auth,
              "lookups": [lk.__dict__ for lk in lookups],
              "findings": [asdict(fd) | {"mitre_name": fd.mitre_name} for fd in findings]}
    report["email"].pop("html_body")  # keep the JSON readable
    out = out_dir / f"{path.stem}.json"
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    typer.echo(f"JSON      : {out}")


@app.command()
def analyze(
    target: Path = typer.Argument(..., exists=True, help="A .eml file or a folder of .eml files"),
    out_dir: Path = typer.Option(Path("reports"), "--out", help="Where to write reports"),
    offline: bool = typer.Option(False, "--offline", help="No threat-intel lookups (nothing leaves this machine)"),
) -> None:
    """Analyse one email or every .eml file in a folder."""
    files = sorted(target.glob("*.eml")) if target.is_dir() else [target]
    if not files:
        raise typer.BadParameter(f"no .eml files in {target}")
    enricher = None
    if not offline:
        load_dotenv()
        enricher = Enricher.from_env()
        if not (enricher.vt_key or enricher.abuse_key or enricher.urlhaus_key):
            typer.echo("No API keys found in .env; running offline. See .env.example.")
            enricher = None
    for f in files:
        _analyze_one(f, out_dir, enricher)


if __name__ == "__main__":
    app()
