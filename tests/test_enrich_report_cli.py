import json
from datetime import datetime
from unittest.mock import patch
from urllib.error import HTTPError

import pytest

from loghunter.cli import main
from loghunter.demo import generate
from loghunter.enrich import Enricher, is_public_ip, summarize
from loghunter.models import Event, Finding
from loghunter.report import ioc_rows, to_ioc_csv, to_json, to_markdown


class FakeResponse:
    def __init__(self, payload):
        self.payload = json.dumps(payload).encode()

    def read(self, *a):
        return self.payload

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


ABUSE = {"data": {"abuseConfidenceScore": 100, "totalReports": 812, "countryCode": "NL", "isp": "Hosting X"}}
VT = {"data": {"attributes": {"last_analysis_stats": {"malicious": 9, "suspicious": 1, "harmless": 80},
                              "as_owner": "Hosting X"}}}


@pytest.fixture
def enricher(tmp_path):
    return Enricher("abuse-key", "vt-key", cache_path=tmp_path / "cache.json", sleep=lambda s: None)


def test_public_ip_detection():
    assert is_public_ip("8.8.8.8")
    assert not any(is_public_ip(ip) for ip in ["10.0.0.1", "192.168.1.1", "203.0.113.45", "127.0.0.1", "nope"])


def test_enrich_skips_private_without_calling_api(enricher):
    with patch("loghunter.enrich.urlopen") as mocked:
        assert enricher.enrich("192.168.0.10") == {"skipped": "IP privada o reservada"}
    mocked.assert_not_called()


def test_enrich_calls_both_apis_and_caches(enricher):
    with patch("loghunter.enrich.urlopen", side_effect=[FakeResponse(ABUSE), FakeResponse(VT)]) as mocked:
        data = enricher.enrich("8.8.4.4")
        again = enricher.enrich("8.8.4.4")
    assert mocked.call_count == 2  # la segunda vez viene de la caché
    assert data["abuseipdb"]["score"] == 100 and data["virustotal"]["malicious"] == 9
    assert again["cached"] is True
    assert "AbuseIPDB 100/100" in summarize(data) and "9/90" in summarize(data)


def test_enrich_api_errors_do_not_crash_and_are_not_cached(enricher):
    err = HTTPError("u", 429, "Too Many", {}, None)
    with patch("loghunter.enrich.urlopen", side_effect=[err, err]):
        data = enricher.enrich("8.8.4.4")
    assert data["abuseipdb"]["error"] == "se agotó la cuota de la API"
    assert not enricher.cache_path.exists()  # los errores no se guardan en caché


def test_api_keys_never_in_cache(enricher):
    with patch("loghunter.enrich.urlopen", side_effect=[FakeResponse(ABUSE), FakeResponse(VT)]):
        enricher.enrich("8.8.4.4")
    cache = enricher.cache_path.read_text()
    assert "abuse-key" not in cache and "vt-key" not in cache


def _finding(ip="203.0.113.45", severity="crítica"):
    ev = Event(datetime(2026, 11, 30, 2, 17), "ssh_accepted", "auth.log", 42, "linea original", ip=ip, user="deploy")
    return Finding("SSH-003", "Acceso exitoso después de múltiples fallos", severity, ["T1110", "T1078"], ip,
                   ["deploy"], 49, datetime(2026, 11, 30, 2, 14), ev.ts, "desc", "rec", [ev])


def test_markdown_report():
    md = to_markdown([_finding()], [{"file": "auth.log", "lines": 10, "events": 9}], datetime(2026, 12, 1))
    assert "| 🔴 crítica | 1 |" in md
    assert "auth.log:42  linea original" in md
    assert "https://attack.mitre.org/techniques/T1110/" in md


def test_mitre_subtechnique_link():
    f = _finding()
    f.mitre = ["T1110.001"]
    assert "techniques/T1110/001/" in to_markdown([f], [])


def test_ioc_rows_merge_by_ip_and_keep_max_severity():
    rows = ioc_rows([_finding(severity="media"), _finding(severity="crítica"), _finding(ip="192.0.2.1")])
    assert [(r["ip"], r["severity"]) for r in rows] == [("203.0.113.45", "crítica"), ("192.0.2.1", "crítica")]
    assert to_ioc_csv([_finding()]).startswith("ip,severity,rules")


def test_json_report_is_valid():
    data = json.loads(to_json([_finding()], []))
    assert data["findings"][0]["evidence"][0]["line_no"] == 42


def test_cli_end_to_end_on_demo_logs(tmp_path, capsys):
    auth, web = generate(tmp_path / "samples")
    out, iocs = tmp_path / "reporte.md", tmp_path / "iocs.csv"
    with pytest.raises(SystemExit) as exit_info:
        main(["analyze", str(auth), str(web), "--year", "2026", "--format", "md", "--out", str(out),
              "--iocs", str(iocs), "--fail-on", "crítica"])
    assert exit_info.value.code == 2  # hay hallazgos críticos
    report = out.read_text(encoding="utf-8")
    for expected in ["SSH-003", "203.0.113.45", "SSH-002", "SSH-004", "SUDO-001", "Log4Shell", "WEB-003"]:
        assert expected in report
    assert "203.0.113.45" in iocs.read_text(encoding="utf-8")
    assert "10.0.0." not in report  # el tráfico interno normal no genera alertas


def test_cli_missing_file(capsys):
    with pytest.raises(SystemExit) as exit_info:
        main(["analyze", "no-existe.log"])
    assert exit_info.value.code == 1
