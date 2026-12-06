"""Enriquecimiento de IOCs (IPs) con AbuseIPDB y VirusTotal.

Buenas prácticas incluidas:
- No se consultan IPs privadas o reservadas (no tiene sentido y filtraría tu red interna).
- Caché en disco con vencimiento: las APIs gratuitas tienen cuotas diarias muy bajas.
- Pausa entre llamadas a VirusTotal (la API gratuita permite 4 por minuto).
- Un error de red o de cuota no detiene el análisis: se reporta en el resultado.
- Las API keys se leen de variables de entorno, nunca del código.
"""

from __future__ import annotations

import ipaddress
import json
import os
import time
from datetime import datetime, timedelta
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"
VIRUSTOTAL_URL = "https://www.virustotal.com/api/v3/ip_addresses/"


def is_public_ip(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def _get_json(url: str, headers: dict, timeout: float = 10.0) -> dict:
    with urlopen(Request(url, headers=headers), timeout=timeout) as resp:
        return json.load(resp)


def _error_message(e: Exception) -> str:
    if isinstance(e, HTTPError):
        return {401: "API key inválida", 403: "acceso denegado", 404: "sin datos para esta IP",
                429: "se agotó la cuota de la API"}.get(e.code, f"error HTTP {e.code}")
    if isinstance(e, (URLError, TimeoutError)):
        return "sin conexión con el servicio"
    return f"respuesta inesperada ({type(e).__name__})"


class Enricher:
    def __init__(
        self,
        abuseipdb_key: str | None = None,
        virustotal_key: str | None = None,
        cache_path: Path = Path(".cache/enrichment.json"),
        ttl: timedelta = timedelta(hours=24),
        vt_min_interval: float = 15.5,
        sleep=time.sleep,
    ) -> None:
        self.abuseipdb_key = abuseipdb_key if abuseipdb_key is not None else os.getenv("ABUSEIPDB_API_KEY")
        self.virustotal_key = virustotal_key if virustotal_key is not None else os.getenv("VT_API_KEY")
        self.cache_path, self.ttl, self.vt_min_interval, self._sleep = cache_path, ttl, vt_min_interval, sleep
        self._last_vt = 0.0
        self._cache = self._load_cache()

    @property
    def enabled(self) -> bool:
        return bool(self.abuseipdb_key or self.virustotal_key)

    def _load_cache(self) -> dict:
        try:
            return json.loads(self.cache_path.read_text(encoding="utf-8"))
        except (FileNotFoundError, json.JSONDecodeError):
            return {}

    def _save_cache(self) -> None:
        self.cache_path.parent.mkdir(parents=True, exist_ok=True)
        self.cache_path.write_text(json.dumps(self._cache, indent=2), encoding="utf-8")

    def abuseipdb(self, ip: str) -> dict:
        try:
            data = _get_json(
                f"{ABUSEIPDB_URL}?{urlencode({'ipAddress': ip, 'maxAgeInDays': 90})}",
                {"Key": self.abuseipdb_key, "Accept": "application/json"},
            )["data"]
            return {
                "score": data.get("abuseConfidenceScore"),
                "reports": data.get("totalReports"),
                "country": data.get("countryCode"),
                "isp": data.get("isp"),
            }
        except Exception as e:  # noqa: BLE001 - cualquier fallo se reporta, no detiene el análisis
            return {"error": _error_message(e)}

    def virustotal(self, ip: str) -> dict:
        wait = self.vt_min_interval - (time.monotonic() - self._last_vt)
        if self._last_vt and wait > 0:
            self._sleep(wait)
        self._last_vt = time.monotonic()
        try:
            attrs = _get_json(VIRUSTOTAL_URL + ip, {"x-apikey": self.virustotal_key})["data"]["attributes"]
            stats = attrs.get("last_analysis_stats", {})
            return {
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "engines": sum(stats.values()),
                "as_owner": attrs.get("as_owner"),
            }
        except Exception as e:  # noqa: BLE001
            return {"error": _error_message(e)}

    def enrich(self, ip: str) -> dict:
        if not is_public_ip(ip):
            return {"skipped": "IP privada o reservada"}
        cached = self._cache.get(ip)
        if cached and datetime.now() - datetime.fromisoformat(cached["at"]) < self.ttl:
            return {**cached["data"], "cached": True}
        data: dict = {}
        if self.abuseipdb_key:
            data["abuseipdb"] = self.abuseipdb(ip)
        if self.virustotal_key:
            data["virustotal"] = self.virustotal(ip)
        if not any("error" in v for v in data.values()):  # no cacheamos errores
            self._cache[ip] = {"at": datetime.now().isoformat(timespec="seconds"), "data": data}
            self._save_cache()
        return data


def summarize(enrichment: dict | None) -> str:
    """Una línea legible para los reportes."""
    if not enrichment:
        return "—"
    if "skipped" in enrichment:
        return enrichment["skipped"]
    parts = []
    if a := enrichment.get("abuseipdb"):
        parts.append(f"AbuseIPDB: {a['error']}" if "error" in a else
                     f"AbuseIPDB {a['score']}/100 ({a['reports']} reportes, {a.get('country') or '?'})")
    if v := enrichment.get("virustotal"):
        parts.append(f"VirusTotal: {v['error']}" if "error" in v else
                     f"VirusTotal {v['malicious']}/{v['engines']} motores la marcan maliciosa")
    return "; ".join(parts) or "—"
