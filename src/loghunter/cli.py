"""loghunter {analyze, demo}"""

from __future__ import annotations

import argparse
import sys
from datetime import timedelta
from pathlib import Path

from .models import SEVERITIES, severity_rank
from .parsers import parse_file
from .report import to_console, to_ioc_csv, to_json, to_markdown
from .rules import Config, run_rules


def cmd_analyze(args: argparse.Namespace) -> int:
    events, stats = [], []
    for name in args.files:
        path = Path(name)
        if not path.is_file():
            print(f"No existe el archivo: {path}", file=sys.stderr)
            return 1
        evs, st = parse_file(path, args.year)
        events += evs
        stats.append(st)

    cfg = Config(
        brute_force_threshold=args.threshold,
        brute_force_window=timedelta(minutes=args.window),
        allowlist=args.allow or [],
    )
    findings = [f for f in run_rules(events, cfg) if severity_rank(f.severity) >= severity_rank(args.min_severity)]

    if args.enrich:
        from .enrich import Enricher

        enricher = Enricher()
        if not enricher.enabled:
            print("Aviso: define ABUSEIPDB_API_KEY y/o VT_API_KEY para enriquecer IPs.", file=sys.stderr)
        else:
            cache: dict[str, dict] = {}
            for f in findings:
                if f.ip:
                    if f.ip not in cache:
                        print(f"Consultando reputación de {f.ip}...", file=sys.stderr)
                        cache[f.ip] = enricher.enrich(f.ip)
                    f.enrichment = cache[f.ip]

    renderers = {"console": to_console, "md": to_markdown, "json": to_json}
    output = renderers[args.format](findings, stats)
    if args.out:
        Path(args.out).write_text(output, encoding="utf-8")
        print(f"Reporte guardado en {args.out}", file=sys.stderr)
    else:
        print(output)
    if args.iocs:
        Path(args.iocs).write_text(to_ioc_csv(findings), encoding="utf-8")
        print(f"IOCs guardados en {args.iocs}", file=sys.stderr)

    # Código de salida útil para automatizar (cron, CI): 2 si hay hallazgos >= --fail-on
    if args.fail_on and any(severity_rank(f.severity) >= severity_rank(args.fail_on) for f in findings):
        return 2
    return 0


def cmd_demo(args: argparse.Namespace) -> int:
    from .demo import generate

    auth, web = generate(Path(args.out_dir))
    print(f"Logs de ejemplo creados: {auth} y {web}")
    print(f"Pruébalos con: loghunter analyze {auth} {web} --year 2026")
    return 0


def main(argv: list[str] | None = None) -> None:
    if hasattr(sys.stdout, "reconfigure"):  # emojis y tildes en consolas de Windows
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")

    parser = argparse.ArgumentParser(prog="loghunter", description="Detecta ataques en logs de SSH, sudo y servidores web")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("analyze", help="Analiza uno o más archivos de log")
    p.add_argument("files", nargs="+", help="auth.log, secure, access.log...")
    p.add_argument("--year", type=int, help="Año de los logs de syslog (no lo incluyen). Por defecto, el actual")
    p.add_argument("--format", choices=["console", "md", "json"], default="console")
    p.add_argument("--out", help="Guardar el reporte en un archivo")
    p.add_argument("--iocs", help="Exportar las IPs sospechosas a CSV")
    p.add_argument("--enrich", action="store_true", help="Consultar reputación en AbuseIPDB/VirusTotal")
    p.add_argument("--allow", nargs="*", help="IPs o redes a ignorar, ej. 10.0.0.0/8")
    p.add_argument("--threshold", type=int, default=5, help="Fallos de SSH para considerar fuerza bruta")
    p.add_argument("--window", type=float, default=5, help="Ventana de fuerza bruta en minutos")
    p.add_argument("--min-severity", choices=SEVERITIES, default="baja")
    p.add_argument("--fail-on", choices=SEVERITIES, help="Salir con código 2 si hay hallazgos de esta severidad o más")
    p.set_defaults(func=cmd_analyze)

    p = sub.add_parser("demo", help="Genera logs de ejemplo con ataques")
    p.add_argument("--out-dir", default="samples")
    p.set_defaults(func=cmd_demo)

    args = parser.parse_args(argv)
    sys.exit(args.func(args))


if __name__ == "__main__":
    main()
