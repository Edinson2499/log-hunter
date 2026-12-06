from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

SEVERITIES = ["baja", "media", "alta", "crítica"]


def severity_rank(severity: str) -> int:
    return SEVERITIES.index(severity)


@dataclass
class Event:
    ts: datetime
    kind: str  # ssh_failed | ssh_accepted | sudo_failed | sudo_cmd | http
    source: str  # archivo de origen
    line_no: int
    raw: str
    ip: str | None = None
    user: str | None = None
    invalid_user: bool = False  # el usuario no existe en el sistema
    detail: str | None = None  # comando de sudo, método de autenticación, etc.
    method: str | None = None
    path: str | None = None
    status: int | None = None
    user_agent: str | None = None

    @property
    def location(self) -> str:
        return f"{self.source}:{self.line_no}"


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    mitre: list[str]
    ip: str | None
    users: list[str]
    count: int
    first_seen: datetime
    last_seen: datetime
    description: str
    recommendation: str
    evidence: list[Event] = field(default_factory=list)
    enrichment: dict | None = None
