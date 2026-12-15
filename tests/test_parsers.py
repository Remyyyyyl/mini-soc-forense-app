from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from minisoc.parsers import parse_evidence
from minisoc.parsers.audit import parse as parse_audit
from minisoc.parsers.sudo import parse as parse_sudo

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "logs"
REF = datetime(2026, 12, 15, tzinfo=UTC)


def test_auth_log_parsing():
    data = (FIXTURES / "auth.log").read_bytes()
    events = parse_evidence("auth", data, reference=REF)
    assert len(events) == 6
    first = events[0]
    assert first.parsed is True
    assert first.action == "ssh_invalid_user"
    assert first.user == "attacker"
    assert first.target == "203.0.113.45"
    assert first.status == "failure"
    assert first.ts == "2026-12-01T10:15:22Z"
    assert first.host == "web01"
    assert first.attrs["source_ip"] == "203.0.113.45"

    accepted = events[3]
    assert accepted.action == "ssh_accepted"
    assert accepted.user == "root"
    assert accepted.attrs["method"] == "publickey"
    assert accepted.attrs["port"] == 53120
    assert events[4].action == "session_opened"
    assert events[4].user == "root"
    # Procedencia exacta
    raw_line = data.splitlines(keepends=True)[0]
    assert first.line_no == 1
    assert first.byte_offset == 0
    assert first.line_sha256 == __import__("hashlib").sha256(raw_line).hexdigest()


def test_sudo_log_parsing():
    data = (FIXTURES / "sudo.log").read_bytes()
    events = parse_evidence("sudo", data, reference=REF)
    assert len(events) == 6
    first = events[0]
    assert first.action == "sudo_command"
    assert first.user == "alice"
    assert first.target == "/usr/bin/cat /etc/passwd"
    assert first.attrs["command"] == "/usr/bin/cat /etc/passwd"
    assert first.attrs["target_user"] == "root"
    assert first.ts == "2026-12-01T10:22:00Z"
    assert first.parsed is True
    assert events[2].attrs["command"].startswith("/usr/bin/scp")


def test_sudo_bare_format_and_malformed():
    data = (
        b"root[7543]: /usr/bin/cat /etc/passwd\n"
        b"linea rara sin formato\n"
    )
    events = parse_sudo(data)
    assert len(events) == 2
    assert events[0].parsed is True
    assert events[0].user == "root"
    assert events[0].attrs["pid"] == "7543"
    assert events[0].target == "/usr/bin/cat /etc/passwd"
    assert events[0].ts is None
    assert events[1].parsed is False
    assert events[1].parse_error


def test_audit_log_grouping_and_provenance():
    data = (FIXTURES / "audit.log").read_bytes()
    events = parse_evidence("audit", data)
    assert len(events) == 6
    first = events[0]
    assert first.action == "audit_openat"
    assert first.user == "uid:1000"
    assert first.target == "/etc/passwd"
    assert first.ts == "2026-12-01T10:30:00Z"
    assert first.attrs["comm"] == "cat"
    assert first.attrs["key"] == "sensitive_file_access"
    assert first.attrs["serial"] == "1001"
    assert len(first.line_refs) == 2
    assert [r.line_no for r in first.line_refs] == [1, 2]
    assert first.raw.count("\n") == 1
    assert events[2].action == "audit_connect"
    assert events[2].attrs["comm"] == "nc"
    assert events[3].target == "/var/log/old1.log"


def test_audit_malformed_and_user_login_record():
    data = (
        b"esto no es auditd\n"
        b'type=USER_LOGIN msg=audit(1796121000.000:2000): pid=1 uid=0 auid=0 msg=\'op=login acct="root" res=success\'\n'
    )
    events = parse_audit(data)
    assert len(events) == 2
    assert events[0].parsed is False
    assert events[1].parsed is True
    assert events[1].action == "audit_user_login"
    assert events[1].user == "root"
    assert events[1].target is None


def test_journald_parsing():
    data = (FIXTURES / "journald.jsonl").read_bytes()
    events = parse_evidence("journald", data)
    assert len(events) == 3
    first = events[0]
    assert first.parsed is True
    assert first.ts == "2026-12-01T10:40:00Z"
    assert first.host == "web01"
    assert first.action == "ssh_accepted"
    assert first.user == "deploy"
    assert first.target == "198.51.100.9"
    assert events[1].action == "sudo_command"
    assert events[1].attrs["command"] == "/usr/bin/rsync -a /var/www/ /tmp/copy/"
    assert events[2].action == "syslog"
    assert events[2].attrs["identifier"] == "systemd"


def test_journald_bad_json_preserved():
    events = parse_evidence("journald", b'{"bad": }\n{"MESSAGE":"hola"}\n')
    assert len(events) == 2
    assert events[0].parsed is False
    assert events[1].parsed is True
    assert events[1].action == "syslog"


def test_syslog_and_auth_detection():
    data = (FIXTURES / "syslog.log").read_bytes()
    events = parse_evidence("syslog", data, reference=REF)
    assert len(events) == 4
    assert events[0].action == "syslog"
    assert events[0].attrs["program"] == "CRON"
    assert events[3].action == "ssh_failed"
    assert events[3].user == "deploy"


def test_syslog_year_inference():
    data = b"Dec 31 23:59:59 host app[1]: hello\n"
    events = parse_evidence("syslog", data, reference=datetime(2027, 1, 1, 0, 5, tzinfo=UTC))
    assert events[0].ts == "2026-12-31T23:59:59Z"
    assert events[0].attrs.get("ts_year_inferred") is True
