"""Reportes: consola, Markdown (para el informe del incidente), JSON (para otras herramientas) y CSV de IOCs."""

from __future__ import annotations

import csv
import io
import json
from collections import Counter
from dataclasses import asdict
from datetime import datetime

from .enrich import summarize
from .models import SEVERITIES, Event, Finding, severity_rank

ICONS = {"crítica": "🔴", "alta": "🟠", "media": "🟡", "baja": "🔵"}
MITRE_URL = "https://attack.mitre.org/techniques/{}/"


def _fmt(ts: datetime) -> str:
    return ts.strftime("%Y-%m-%d %H:%M:%S")


def _mitre_link(technique: str) -> str:
    return f"[{technique}]({MITRE_URL.format(technique.replace('.', '/'))})"


def ioc_rows(findings: list[Finding]) -> list[dict]:
    """Una fila por IP: severidad máxima, reglas que disparó y enriquecimiento."""
    by_ip: dict[str, list[Finding]] = {}
    for f in findings:
        if f.ip:
            by_ip.setdefault(f.ip, []).append(f)
    rows = []
    for ip, fs in by_ip.items():
        rows.append({
            "ip": ip,
            "severity": max((f.severity for f in fs), key=severity_rank),
            "rules": ", ".join(sorted({f.rule_id for f in fs})),
            "events": max(f.count for f in fs),  # max y no suma: las reglas comparten eventos
            "first_seen": _fmt(min(f.first_seen for f in fs)),
            "last_seen": _fmt(max(f.last_seen for f in fs)),
            "reputation": summarize(next((f.enrichment for f in fs if f.enrichment), None)),
        })
    return sorted(rows, key=lambda r: (-severity_rank(r["severity"]), r["first_seen"]))


def to_console(findings: list[Finding], stats: list[dict]) -> str:
    lines = [f"Archivos analizados: {', '.join(f'{s['file']} ({s['events']}/{s['lines']} líneas)' for s in stats)}"]
    counts = Counter(f.severity for f in findings)
    lines.append("Hallazgos: " + "  ".join(f"{ICONS[s]} {s}: {counts.get(s, 0)}" for s in reversed(SEVERITIES)))
    for f in findings:
        lines += [
            "",
            f"{ICONS[f.severity]} [{f.severity.upper()}] {f.rule_id} {f.title}"
            + (f" — {f.ip}" if f.ip else ""),
            f"   {f.description}",
            f"   MITRE: {', '.join(f.mitre)} | {_fmt(f.first_seen)} → {_fmt(f.last_seen)}",
        ]
        if f.enrichment:
            lines.append(f"   Reputación: {summarize(f.enrichment)}")
        lines.append(f"   ➜ {f.recommendation}")
    if not findings:
        lines.append("\nSin hallazgos con los umbrales actuales.")
    return "\n".join(lines)


def _evidence_block(events: list[Event]) -> list[str]:
    return ["```text", *[f"{e.location}  {e.raw}" for e in events], "```"]


def to_markdown(findings: list[Finding], stats: list[dict], generated: datetime | None = None) -> str:
    generated = generated or datetime.now()
    counts = Counter(f.severity for f in findings)
    out = [
        "# Reporte de análisis de logs",
        "",
        f"Generado: {_fmt(generated)} · Herramienta: loghunter",
        "",
        "## Resumen",
        "",
        "| Severidad | Hallazgos |",
        "|---|---|",
        *[f"| {ICONS[s]} {s} | {counts.get(s, 0)} |" for s in reversed(SEVERITIES)],
        "",
        "Archivos analizados: " + ", ".join(f"`{s['file']}` ({s['events']} eventos de {s['lines']} líneas)"
                                            for s in stats),
        "",
    ]
    rows = ioc_rows(findings)
    if rows:
        out += [
            "## Indicadores de compromiso (IPs)",
            "",
            "| IP | Severidad | Reglas | Eventos | Primera vez | Última vez | Reputación |",
            "|---|---|---|---|---|---|---|",
            *[f"| `{r['ip']}` | {ICONS[r['severity']]} {r['severity']} | {r['rules']} | {r['events']} | "
              f"{r['first_seen']} | {r['last_seen']} | {r['reputation']} |" for r in rows],
            "",
        ]
    out += ["## Hallazgos", ""]
    for i, f in enumerate(findings, 1):
        out += [
            f"### {i}. {ICONS[f.severity]} {f.title}" + (f" — `{f.ip}`" if f.ip else ""),
            "",
            f"- **Regla:** {f.rule_id} · **Severidad:** {f.severity}",
            f"- **MITRE ATT&CK:** {', '.join(_mitre_link(t) for t in f.mitre)}",
            f"- **Periodo:** {_fmt(f.first_seen)} → {_fmt(f.last_seen)}",
        ]
        if f.users:
            shown = ", ".join(f"`{u}`" for u in f.users[:10]) + (" …" if len(f.users) > 10 else "")
            out.append(f"- **Usuarios:** {shown}")
        if f.enrichment:
            out.append(f"- **Reputación:** {summarize(f.enrichment)}")
        out += ["", f.description, "", f"**Recomendación:** {f.recommendation}", "", "**Evidencia:**", "",
                *_evidence_block(f.evidence), ""]
    if not findings:
        out.append("Sin hallazgos con los umbrales actuales.")
    return "\n".join(out) + "\n"


def to_json(findings: list[Finding], stats: list[dict]) -> str:
    def default(o):
        return o.isoformat() if isinstance(o, datetime) else str(o)

    return json.dumps({"stats": stats, "findings": [asdict(f) for f in findings]},
                      ensure_ascii=False, indent=2, default=default)


def to_ioc_csv(findings: list[Finding]) -> str:
    buf = io.StringIO()
    rows = ioc_rows(findings)
    writer = csv.DictWriter(buf, fieldnames=["ip", "severity", "rules", "events", "first_seen", "last_seen",
                                             "reputation"])
    writer.writeheader()
    writer.writerows(rows)
    return buf.getvalue()
