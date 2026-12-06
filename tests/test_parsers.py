from datetime import datetime

from loghunter.parsers import AuthLogParser, parse_access_line, parse_file

FAILED = "Nov 30 02:14:00 web sshd[4242]: Failed password for deploy from 203.0.113.45 port 50122 ssh2"
FAILED_INVALID = "Nov 30 04:40:00 web sshd[11]: Failed password for invalid user admin from 198.51.100.23 port 4 ssh2"
ACCEPTED = "Nov 30 02:17:19 web sshd[4243]: Accepted publickey for deploy from 203.0.113.45 port 50200 ssh2: RSA SHA256:x"
ISO = "2026-11-30T02:14:00.123456-05:00 web sshd[1]: Failed password for root from 2001:db8::1 port 22 ssh2"
SUDO_FAIL = ("Nov 30 15:05:00 web sudo: practicante : 3 incorrect password attempts ; TTY=pts/0 ; "
             "PWD=/home/practicante ; USER=root ; COMMAND=/bin/bash")
SUDO_OK = "Nov 30 02:19:00 web sudo:   deploy : TTY=pts/1 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/bin/id"
ACCESS = ('198.51.100.77 - - [30/Nov/2026:13:02:03 -0500] "GET /productos?id=1%20UNION%20SELECT HTTP/1.1" 200 512 '
          '"-" "sqlmap/1.8"')


def parse(line):
    return AuthLogParser("auth.log", 2026).parse_line(line, 1)


def test_ssh_failed():
    e = parse(FAILED)
    assert (e.kind, e.user, e.ip, e.invalid_user) == ("ssh_failed", "deploy", "203.0.113.45", False)
    assert e.ts == datetime(2026, 11, 30, 2, 14)


def test_ssh_failed_invalid_user():
    e = parse(FAILED_INVALID)
    assert e.user == "admin" and e.invalid_user


def test_ssh_accepted():
    e = parse(ACCEPTED)
    assert (e.kind, e.user, e.detail) == ("ssh_accepted", "deploy", "publickey")


def test_iso_timestamp_and_ipv6():
    e = parse(ISO)
    assert e.ip == "2001:db8::1" and e.ts == datetime(2026, 11, 30, 2, 14)


def test_sudo_lines():
    fail, ok = parse(SUDO_FAIL), parse(SUDO_OK)
    assert fail.kind == "sudo_failed" and fail.user == "practicante" and fail.detail.startswith("3 intentos")
    assert ok.kind == "sudo_cmd" and ok.user == "deploy" and "/usr/bin/id" in ok.detail


def test_irrelevant_lines_are_ignored():
    assert parse("Nov 30 02:14:00 web CRON[1]: pam_unix(cron:session): session opened") is None
    assert parse("basura sin formato") is None


def test_year_rollover():
    p = AuthLogParser("auth.log", 2026)
    dec = p.parse_line(FAILED.replace("Nov 30", "Dec 31"), 1)
    jan = p.parse_line(FAILED.replace("Nov 30", "Jan  1"), 2)
    assert dec.ts.year == 2026 and jan.ts.year == 2027


def test_access_log():
    e = parse_access_line(ACCESS, 7, "access.log")
    assert (e.ip, e.method, e.status, e.user_agent) == ("198.51.100.77", "GET", 200, "sqlmap/1.8")
    assert e.ts == datetime(2026, 11, 30, 13, 2, 3) and e.location == "access.log:7"


def test_parse_file_mixed_and_windows_line_endings(tmp_path):
    path = tmp_path / "mixto.log"
    path.write_bytes(f"{FAILED}\r\n{ACCESS}\r\nlinea rara\r\n\r\n".encode())
    events, stats = parse_file(path, 2026)
    assert [e.kind for e in events] == ["ssh_failed", "http"]
    assert stats["lines"] == 3 and stats["events"] == 2
