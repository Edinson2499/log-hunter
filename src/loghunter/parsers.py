"""Parsers de logs.

Soporta:
- auth.log / secure / salida de journalctl (sshd y sudo), en formato syslog clásico
  ("Nov 30 10:15:02 host sshd[123]: ...") o ISO 8601 de rsyslog moderno.
- Logs de acceso de Apache/Nginx en formato "combined".

Los meses se interpretan con una tabla propia en lugar de strptime("%b"), porque %b depende del
idioma del sistema y fallaría en un Windows en español.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path

from .models import Event

MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], start=1)}

SYSLOG = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2}) (?P<time>\d{2}:\d{2}:\d{2}) (?P<host>\S+) "
    r"(?P<proc>[\w\-./]+)(?:\[\d+\])?: (?P<msg>.*)$"
)
ISO_SYSLOG = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})? (?P<host>\S+) "
    r"(?P<proc>[\w\-./]+)(?:\[\d+\])?: (?P<msg>.*)$"
)
SSH_FAILED = re.compile(
    r"Failed (?P<method>password|publickey|keyboard-interactive/pam) for (?P<invalid>invalid user )?"
    r"(?P<user>\S*) from (?P<ip>[0-9a-fA-F.:]+) port \d+"
)
SSH_ACCEPTED = re.compile(
    r"Accepted (?P<method>password|publickey|keyboard-interactive/pam) for (?P<user>\S+) "
    r"from (?P<ip>[0-9a-fA-F.:]+) port \d+"
)
SUDO_FAILED = re.compile(r"^\s*(?P<user>\S+) : (?P<n>\d+) incorrect password attempts? ;.*COMMAND=(?P<cmd>.*)$")
SUDO_CMD = re.compile(r"^\s*(?P<user>\S+) : TTY=\S+ ; PWD=\S+ ; USER=(?P<target>\S+) ; COMMAND=(?P<cmd>.*)$")

ACCESS = re.compile(
    r'^(?P<ip>[0-9a-fA-F.:]+) \S+ \S+ \[(?P<day>\d{2})/(?P<mon>[A-Z][a-z]{2})/(?P<year>\d{4}):'
    r'(?P<time>\d{2}:\d{2}:\d{2}) [+-]\d{4}\] "(?P<method>[A-Z]+) (?P<path>\S+)(?: HTTP/[\d.]+)?" '
    r'(?P<status>\d{3}) \S+(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?'
)


class AuthLogParser:
    """Parser con estado: syslog no trae el año, así que lo inferimos y detectamos el cambio de año."""

    def __init__(self, source: str, year: int) -> None:
        self.source, self.year = source, year
        self._last: datetime | None = None

    def _syslog_ts(self, m: re.Match) -> datetime:
        ts = datetime.strptime(f"{self.year}-{MONTHS[m['mon']]:02d}-{int(m['day']):02d} {m['time']}",
                               "%Y-%m-%d %H:%M:%S")
        if self._last and ts < self._last and (self._last - ts).days > 300:  # dic -> ene
            self.year += 1
            ts = ts.replace(year=self.year)
        self._last = ts
        return ts

    def parse_line(self, line: str, line_no: int) -> Event | None:
        if m := SYSLOG.match(line):
            if m["mon"] not in MONTHS:
                return None
            ts = self._syslog_ts(m)
        elif m := ISO_SYSLOG.match(line):
            ts = datetime.fromisoformat(m["ts"])
        else:
            return None
        msg, proc = m["msg"], m["proc"]
        base = {"ts": ts, "source": self.source, "line_no": line_no, "raw": line}

        if proc.startswith("sshd"):
            if f := SSH_FAILED.search(msg):
                return Event(kind="ssh_failed", ip=f["ip"], user=f["user"] or "(vacío)",
                             invalid_user=bool(f["invalid"]), detail=f["method"], **base)
            if a := SSH_ACCEPTED.search(msg):
                return Event(kind="ssh_accepted", ip=a["ip"], user=a["user"], detail=a["method"], **base)
        elif proc == "sudo":
            if s := SUDO_FAILED.match(msg):
                return Event(kind="sudo_failed", user=s["user"], detail=f"{s['n']} intentos: {s['cmd']}", **base)
            if s := SUDO_CMD.match(msg):
                return Event(kind="sudo_cmd", user=s["user"], detail=f"como {s['target']}: {s['cmd']}", **base)
        return None


def parse_access_line(line: str, line_no: int, source: str) -> Event | None:
    m = ACCESS.match(line)
    if not m or m["mon"] not in MONTHS:
        return None
    ts = datetime.strptime(f"{m['year']}-{MONTHS[m['mon']]:02d}-{m['day']} {m['time']}", "%Y-%m-%d %H:%M:%S")
    return Event(
        ts=ts, kind="http", source=source, line_no=line_no, raw=line, ip=m["ip"],
        method=m["method"], path=m["path"], status=int(m["status"]), user_agent=m["ua"] or "",
    )


def iter_lines(path: Path) -> Iterator[tuple[int, str]]:
    with path.open(encoding="utf-8", errors="replace") as f:
        for n, line in enumerate(f, start=1):
            line = line.rstrip("\r\n")
            if line:
                yield n, line


def parse_file(path: Path, year: int | None = None) -> tuple[list[Event], dict]:
    """Detecta el formato línea a línea. Devuelve eventos y estadísticas de parseo."""
    auth = AuthLogParser(path.name, year or datetime.now().year)
    events: list[Event] = []
    stats = {"file": str(path), "lines": 0, "events": 0}
    for n, line in iter_lines(path):
        stats["lines"] += 1
        event = parse_access_line(line, n, path.name) or auth.parse_line(line, n)
        if event:
            events.append(event)
    stats["events"] = len(events)
    return events, stats
