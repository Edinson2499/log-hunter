"""Reglas de detección, cada una mapeada a MITRE ATT&CK.

Todas son heurísticas con umbrales configurables: el objetivo es priorizar qué revisar,
no reemplazar el criterio del analista.
"""

from __future__ import annotations

import ipaddress
import re
from collections import Counter, defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import timedelta
from urllib.parse import unquote_plus

from .models import Event, Finding, severity_rank


@dataclass
class Config:
    brute_force_threshold: int = 5
    brute_force_window: timedelta = timedelta(minutes=5)
    spray_min_users: int = 4
    spray_window: timedelta = timedelta(minutes=10)
    success_min_failures: int = 3
    success_lookback: timedelta = timedelta(minutes=30)
    post_login_window: timedelta = timedelta(hours=2)
    sudo_failed_threshold: int = 3
    not_found_threshold: int = 30
    not_found_window: timedelta = timedelta(minutes=1)
    max_evidence: int = 6
    allowlist: list[str] = field(default_factory=list)  # IPs o redes CIDR que no deben alertar


def max_in_window(events: list[Event], window: timedelta, key: Callable[[list[Event]], int] = len):
    """Ventana deslizante: devuelve (valor máximo de `key`, eventos de esa ventana). `events` ordenado."""
    best, best_slice, start = 0, [], 0
    for end in range(len(events)):
        while events[end].ts - events[start].ts > window:
            start += 1
        current = events[start : end + 1]
        value = key(current)
        if value > best:
            best, best_slice = value, current
    return best, best_slice


def _by_ip(events: list[Event], kind: str) -> dict[str, list[Event]]:
    groups: dict[str, list[Event]] = defaultdict(list)
    for e in events:
        if e.kind == kind and e.ip:
            groups[e.ip].append(e)
    return groups


def plural(n: int, singular: str, plural_form: str) -> str:
    return f"{n} {singular if n == 1 else plural_form}"


def _users(events: list[Event]) -> list[str]:
    return sorted({e.user for e in events if e.user})


# ---------- SSH ----------


def brute_force(events: list[Event], cfg: Config) -> list[Finding]:
    findings = []
    for ip, fails in _by_ip(events, "ssh_failed").items():
        count, window = max_in_window(fails, cfg.brute_force_window)
        if count >= cfg.brute_force_threshold:
            severity = "alta" if count >= 4 * cfg.brute_force_threshold else "media"
            minutes = cfg.brute_force_window.total_seconds() / 60
            findings.append(Finding(
                "SSH-001", "Fuerza bruta contra SSH", severity, ["T1110.001"], ip, _users(fails), len(fails),
                fails[0].ts, fails[-1].ts,
                f"{len(fails)} intentos fallidos desde {ip} (pico de {count} en {minutes:g} min).",
                "Bloquear la IP (fail2ban o firewall), desactivar el login por contraseña y usar llaves SSH.",
                window[: cfg.max_evidence],
            ))
    return findings


def password_spraying(events: list[Event], cfg: Config) -> list[Finding]:
    findings = []
    for ip, fails in _by_ip(events, "ssh_failed").items():
        distinct, window = max_in_window(fails, cfg.spray_window, key=lambda w: len({e.user for e in w}))
        if distinct >= cfg.spray_min_users:
            invalid = sum(e.invalid_user for e in fails)
            findings.append(Finding(
                "SSH-002", "Password spraying / enumeración de usuarios", "alta", ["T1110.003", "T1087"], ip,
                _users(fails), len(fails), fails[0].ts, fails[-1].ts,
                f"{ip} probó {distinct} usuarios distintos en una ventana corta "
                f"({invalid} intentos con usuarios que no existen).",
                "Bloquear la IP, revisar si alguno de los usuarios existentes tiene contraseña débil y "
                "limitar quién puede entrar por SSH (AllowUsers).",
                window[: cfg.max_evidence],
            ))
    return findings


def success_after_failures(events: list[Event], cfg: Config) -> list[Finding]:
    """La regla más importante: varios fallos y luego un acceso exitoso = posible cuenta comprometida."""
    fails_by_ip = _by_ip(events, "ssh_failed")
    sudo_cmds = [e for e in events if e.kind == "sudo_cmd"]
    findings, seen = [], set()
    for ok in (e for e in events if e.kind == "ssh_accepted"):
        if (ok.ip, ok.user) in seen:
            continue
        prior = [f for f in fails_by_ip.get(ok.ip, []) if ok.ts - cfg.success_lookback <= f.ts <= ok.ts]
        if len(prior) < cfg.success_min_failures:
            continue
        seen.add((ok.ip, ok.user))
        after = [c for c in sudo_cmds if c.user == ok.user and ok.ts <= c.ts <= ok.ts + cfg.post_login_window]
        post = ""
        if after:
            post = f" Después del acceso, '{ok.user}' ejecutó {plural(len(after), 'comando', 'comandos')} con sudo."
        findings.append(Finding(
            "SSH-003", "Acceso exitoso después de múltiples fallos", "crítica", ["T1110", "T1078"], ok.ip,
            [ok.user], len(prior) + 1, prior[0].ts, ok.ts,
            f"{len(prior)} fallos desde {ok.ip} y luego acceso exitoso como '{ok.user}' ({ok.detail}). "
            f"Posible cuenta comprometida.{post}",
            f"Tratar como incidente: confirmar con el dueño de '{ok.user}', cambiar su contraseña, cerrar "
            "sus sesiones, revisar los comandos ejecutados y bloquear la IP.",
            prior[-(cfg.max_evidence - 1):] + [ok] + after[: cfg.max_evidence],
        ))
    return findings


def root_login(events: list[Event], cfg: Config) -> list[Finding]:
    logins = [e for e in events if e.kind == "ssh_accepted" and e.user == "root"]
    findings = []
    for ip in sorted({e.ip for e in logins if e.ip}):
        mine = [e for e in logins if e.ip == ip]
        findings.append(Finding(
            "SSH-004", "Inicio de sesión directo como root", "alta", ["T1078.003"], ip, ["root"], len(mine),
            mine[0].ts, mine[-1].ts,
            f"{plural(len(mine), 'inicio', 'inicios')} de sesión como root por SSH desde {ip}.",
            "Configurar 'PermitRootLogin no' y usar un usuario normal con sudo para tener trazabilidad.",
            mine[: cfg.max_evidence],
        ))
    return findings


def sudo_failures(events: list[Event], cfg: Config) -> list[Finding]:
    by_user: dict[str, list[Event]] = defaultdict(list)
    for e in events:
        if e.kind == "sudo_failed" and e.user:
            by_user[e.user].append(e)
    findings = []
    for user, fails in by_user.items():
        attempts = sum(int(e.detail.split()[0]) for e in fails if e.detail)
        if attempts >= cfg.sudo_failed_threshold:
            findings.append(Finding(
                "SUDO-001", "Intentos fallidos de escalar privilegios con sudo", "media", ["T1548.003"], None,
                [user], attempts, fails[0].ts, fails[-1].ts,
                f"'{user}' falló {attempts} veces la contraseña de sudo.",
                "Confirmar con el usuario; si no fue él, su cuenta puede estar comprometida.",
                fails[: cfg.max_evidence],
            ))
    return findings


# ---------- Web ----------

# nombre -> (patrón, técnicas MITRE, recomendación)
WEB_ATTACKS = {
    "Inyección SQL": (re.compile(
        r"union(\s|/\*.*?\*/)+(all\s+)?select|'\s*or\s*'?\d+'?\s*=\s*'?\d|\bor\s+1\s*=\s*1|sleep\(\s*\d+\s*\)|"
        r"information_schema|benchmark\(", re.I), ["T1190"],
        "Revisar el endpoint afectado y usar consultas parametrizadas; revisar los logs de la base de datos "
        "para ver si hubo extracción de datos."),
    "Cross-site scripting (XSS)": (re.compile(r"<\s*script|javascript:|on(error|load)\s*=|<\s*svg", re.I), ["T1189"],
        "Escapar la salida HTML del parámetro afectado y configurar una Content-Security-Policy."),
    "Path traversal / lectura de archivos": (re.compile(r"\.\./|\.\.\\|/etc/passwd|win\.ini|/proc/self", re.I),
        ["T1190", "T1083"],
        "No construir rutas de archivo con datos del usuario; usar una lista de archivos permitidos."),
    "Inyección de comandos": (re.compile(r"(;|\||`|\$\()\s*(cat|id|whoami|wget|curl|uname|nc|bash)\b", re.I),
        ["T1190", "T1059"],
        "No pasar datos del usuario a la shell; si responde 2xx, revisar procesos y conexiones del servidor."),
    "Log4Shell (CVE-2021-44228)": (re.compile(r"\$\{\s*(jndi|lower|upper|::-)", re.I), ["T1190"],
        "Verificar si alguna aplicación usa Log4j 2 vulnerable (< 2.17.1) y actualizarla; revisar conexiones "
        "salientes LDAP/RMI del servidor."),
}
SCANNERS = re.compile(r"sqlmap|nikto|nmap|masscan|gobuster|dirbuster|feroxbuster|wpscan|nuclei|zgrab|acunetix|"
                      r"hydra|ffuf", re.I)


def _decoded(e: Event) -> str:
    path = e.path or ""
    return f"{unquote_plus(unquote_plus(path))} {e.user_agent or ''}"  # doble decodificación: %252e -> %2e -> .


def web_attacks(events: list[Event], cfg: Config) -> list[Finding]:
    groups: dict[tuple[str, str], list[Event]] = defaultdict(list)
    for e in events:
        if e.kind != "http" or not e.ip:
            continue
        text = _decoded(e)
        for name, (pattern, _, _) in WEB_ATTACKS.items():
            if pattern.search(text):
                groups[(e.ip, name)].append(e)
    findings = []
    for (ip, name), hits in groups.items():
        ok = [h for h in hits if h.status and 200 <= h.status < 300]
        note = (f" {plural(len(ok), 'respuesta', 'respuestas')} {ok[0].status}: revisar si el ataque tuvo éxito."
                if ok else " Ninguna respondió 2xx.")
        _, mitre, advice = WEB_ATTACKS[name]
        findings.append(Finding(
            "WEB-001", f"Ataque web: {name}", "crítica" if ok else "alta", mitre, ip, [], len(hits),
            hits[0].ts, hits[-1].ts,
            f"{plural(len(hits), 'petición', 'peticiones')} con patrones de {name} desde {ip}.{note}",
            f"{advice} Bloquear la IP.",
            (ok + [h for h in hits if h not in ok])[: cfg.max_evidence],
        ))
    return findings


def scanners(events: list[Event], cfg: Config) -> list[Finding]:
    by_ip: dict[str, list[Event]] = defaultdict(list)
    for e in events:
        if e.kind == "http" and e.ip and e.user_agent and SCANNERS.search(e.user_agent):
            by_ip[e.ip].append(e)
    findings = []
    for ip, hits in by_ip.items():
        tools = Counter(SCANNERS.search(h.user_agent or "")[0].lower() for h in hits)
        findings.append(Finding(
            "WEB-002", "Herramienta de escaneo detectada", "media", ["T1595"], ip, [], len(hits),
            hits[0].ts, hits[-1].ts,
            f"{ip} usó {', '.join(tools)} ({plural(len(hits), 'petición', 'peticiones')}).",
            "Bloquear la IP. Si el escaneo es un pentest autorizado, agregarla a la allowlist.",
            hits[: cfg.max_evidence],
        ))
    return findings


def not_found_burst(events: list[Event], cfg: Config) -> list[Finding]:
    by_ip: dict[str, list[Event]] = defaultdict(list)
    for e in events:
        if e.kind == "http" and e.ip and e.status == 404:
            by_ip[e.ip].append(e)
    findings = []
    for ip, hits in by_ip.items():
        count, window = max_in_window(hits, cfg.not_found_window)
        if count >= cfg.not_found_threshold:
            findings.append(Finding(
                "WEB-003", "Enumeración de directorios (ráfaga de 404)", "media", ["T1595.003"], ip, [], len(hits),
                hits[0].ts, hits[-1].ts,
                f"{ip} generó {count} respuestas 404 en {cfg.not_found_window.total_seconds():g} s "
                f"({len(hits)} en total): típico de herramientas como gobuster o ffuf.",
                "Bloquear o limitar la tasa de peticiones (rate limiting) de la IP.",
                window[: cfg.max_evidence],
            ))
    return findings


RULES = [success_after_failures, brute_force, password_spraying, root_login, sudo_failures,
         web_attacks, scanners, not_found_burst]


def _allowed(ip: str | None, allowlist: list[str]) -> bool:
    if not ip or not allowlist:
        return False
    try:
        addr = ipaddress.ip_address(ip)
        return any(addr in ipaddress.ip_network(net, strict=False) for net in allowlist)
    except ValueError:
        return False


def run_rules(events: list[Event], cfg: Config | None = None) -> list[Finding]:
    cfg = cfg or Config()
    events = sorted(events, key=lambda e: e.ts)
    findings = [f for rule in RULES for f in rule(events, cfg) if not _allowed(f.ip, cfg.allowlist)]
    return sorted(findings, key=lambda f: (-severity_rank(f.severity), f.first_seen))
