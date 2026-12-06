from datetime import datetime, timedelta

import pytest

from loghunter.models import Event
from loghunter.rules import Config, max_in_window, run_rules

T0 = datetime(2026, 11, 30, 2, 0)


def ssh(kind, ip, user="deploy", sec=0, invalid=False, detail="password"):
    return Event(T0 + timedelta(seconds=sec), kind, "auth.log", 1, "raw", ip=ip, user=user,
                 invalid_user=invalid, detail=detail)


def http(ip, path="/", status=200, ua="Mozilla/5.0", sec=0):
    return Event(T0 + timedelta(seconds=sec), "http", "access.log", 1, "raw", ip=ip, method="GET", path=path,
                 status=status, user_agent=ua)


def rule_ids(findings):
    return sorted(f.rule_id for f in findings)


def test_max_in_window():
    evs = [ssh("ssh_failed", "1.1.1.1", sec=s) for s in (0, 10, 20, 400, 410)]
    count, window = max_in_window(evs, timedelta(minutes=1))
    assert count == 3 and window[0].ts == T0


def test_brute_force_needs_threshold_inside_window():
    spread = [ssh("ssh_failed", "203.0.113.5", sec=i * 120) for i in range(6)]  # 1 cada 2 min
    assert run_rules(spread) == []
    fast = [ssh("ssh_failed", "203.0.113.5", sec=i * 5) for i in range(6)]
    [f] = run_rules(fast)
    assert f.rule_id == "SSH-001" and f.severity == "media" and f.count == 6


def test_brute_force_high_severity_when_massive():
    evs = [ssh("ssh_failed", "203.0.113.5", sec=i) for i in range(25)]
    assert run_rules(evs)[0].severity == "alta"


def test_success_after_failures_is_critical_and_includes_post_login_sudo():
    evs = [ssh("ssh_failed", "203.0.113.45", sec=i * 3) for i in range(5)]
    evs.append(ssh("ssh_accepted", "203.0.113.45", sec=60))
    evs.append(Event(T0 + timedelta(minutes=5), "sudo_cmd", "auth.log", 9, "raw", user="deploy",
                     detail="como root: /usr/bin/cat /etc/shadow"))
    findings = run_rules(evs)
    assert findings[0].rule_id == "SSH-003" and findings[0].severity == "crítica"
    assert "ejecutó 1 comando con sudo" in findings[0].description
    assert findings[0].evidence[-1].kind == "sudo_cmd"


def test_success_from_other_ip_is_not_flagged():
    evs = [ssh("ssh_failed", "203.0.113.45", sec=i) for i in range(5)]
    evs.append(ssh("ssh_accepted", "10.0.0.5", sec=60))
    assert "SSH-003" not in rule_ids(run_rules(evs))


def test_success_long_after_failures_is_not_flagged():
    evs = [ssh("ssh_failed", "203.0.113.45", sec=i) for i in range(5)]
    evs.append(ssh("ssh_accepted", "203.0.113.45", sec=3 * 3600))
    assert "SSH-003" not in rule_ids(run_rules(evs))


def test_password_spraying():
    users = ["admin", "test", "oracle", "pi", "guest"]
    evs = [ssh("ssh_failed", "198.51.100.23", user=u, sec=i * 10, invalid=True) for i, u in enumerate(users)]
    ids = rule_ids(run_rules(evs))
    assert "SSH-002" in ids


def test_root_login_and_sudo_failures():
    evs = [ssh("ssh_accepted", "192.0.2.10", user="root")]
    evs += [Event(T0 + timedelta(minutes=m), "sudo_failed", "auth.log", 1, "raw", user="bob",
                  detail="2 intentos: /bin/bash") for m in (1, 2)]
    assert rule_ids(run_rules(evs)) == ["SSH-004", "SUDO-001"]


@pytest.mark.parametrize(
    "path, attack",
    [
        ("/p?id=1%20UNION%20SELECT%20null--", "Inyección SQL"),
        ("/p?id=1'%20or%20'1'='1", "Inyección SQL"),
        ("/buscar?q=%3Cscript%3Ealert(1)%3C/script%3E", "XSS"),
        ("/f?file=..%2F..%2Fetc%2Fpasswd", "Path traversal"),
        ("/f?file=%252e%252e%252fetc%252fpasswd", "Path traversal"),  # doble codificación
        ("/ping?h=8.8.8.8;cat%20/etc/hosts", "Inyección de comandos"),
    ],
)
def test_web_attack_patterns(path, attack):
    [f] = [f for f in run_rules([http("198.51.100.7", path, status=500)]) if f.rule_id == "WEB-001"]
    assert attack in f.title and f.severity == "alta"


def test_log4shell_in_user_agent_and_2xx_escalates_to_critical():
    [f] = run_rules([http("203.0.113.99", ua="${jndi:ldap://x/a}", status=200)])
    assert "Log4Shell" in f.title and f.severity == "crítica"


def test_normal_traffic_has_no_findings():
    evs = [http("181.50.1.1", p) for p in ["/", "/productos?cat=cerveza", "/contacto", "/img/logo.png"]]
    evs += [ssh("ssh_accepted", "10.0.0.5", detail="publickey"), ssh("ssh_failed", "10.0.0.5", sec=1)]
    assert run_rules(evs) == []


def test_scanner_and_404_burst():
    evs = [http("203.0.113.99", f"/w{i}", status=404, ua="gobuster/3.6", sec=i) for i in range(35)]
    assert rule_ids(run_rules(evs)) == ["WEB-002", "WEB-003"]


def test_allowlist_supports_cidr():
    evs = [ssh("ssh_failed", "10.0.0.8", sec=i) for i in range(10)]
    assert run_rules(evs, Config(allowlist=["10.0.0.0/24"])) == []
    assert run_rules(evs, Config(allowlist=["10.0.1.0/24"])) != []


def test_findings_sorted_by_severity():
    evs = [ssh("ssh_failed", "203.0.113.5", sec=i) for i in range(6)] + [ssh("ssh_accepted", "192.0.2.1", user="root")]
    sev = [f.severity for f in run_rules(evs)]
    assert sev == ["alta", "media"]
