from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from ..util import iso_utc, sha256_bytes, sha256_text, utcnow


@dataclass
class LineRef:
    line_no: int
    offset: int
    sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {"line_no": self.line_no, "offset": self.offset, "sha256": self.sha256}


@dataclass
class ParsedEvent:
    line_no: int
    byte_offset: int
    line_sha256: str
    raw: str
    parsed: bool = False
    ts: str | None = None
    ts_raw: str | None = None
    host: str | None = None
    user: str | None = None
    action: str | None = None
    target: str | None = None
    status: str | None = None
    attrs: dict[str, Any] = field(default_factory=dict)
    parser: str = ""
    parse_error: str | None = None
    line_refs: list[LineRef] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not self.line_refs:
            self.line_refs = [LineRef(self.line_no, self.byte_offset, self.line_sha256)]

    def refs_json(self) -> list[dict[str, Any]]:
        return [r.to_dict() for r in self.line_refs]


def iter_lines(data: bytes) -> Iterator[tuple[int, int, bytes, str, str]]:
    """Yield (line_no, byte_offset, raw_bytes_with_eol, text, line_sha256)."""
    line_no = 0
    offset = 0
    for raw in data.splitlines(keepends=True):
        line_no += 1
        line_sha = sha256_bytes(raw)
        text = raw.decode("utf-8", "replace").rstrip("\r\n")
        yield line_no, offset, raw, text, line_sha
        offset += len(raw)
    if data and not data.endswith((b"\n", b"\r")):
        return


MONTHS = {
    "Jan": 1,
    "Feb": 2,
    "Mar": 3,
    "Apr": 4,
    "May": 5,
    "Jun": 6,
    "Jul": 7,
    "Aug": 8,
    "Sep": 9,
    "Oct": 10,
    "Nov": 11,
    "Dec": 12,
}


def parse_rfc3164(ts_text: str, reference: datetime | None = None) -> tuple[datetime | None, bool]:
    match = re.match(
        r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<h>\d{2}):(?P<m>\d{2}):(?P<s>\d{2})$",
        ts_text.strip(),
    )
    if not match:
        return None, False
    ref = (reference or utcnow()).astimezone(UTC)
    year = ref.year
    try:
        dt = datetime(
            year,
            MONTHS[match.group("mon")],
            int(match.group("day")),
            int(match.group("h")),
            int(match.group("m")),
            int(match.group("s")),
            tzinfo=UTC,
        )
    except (ValueError, KeyError):
        return None, False
    inferred = False
    if dt > ref + timedelta(days=1):
        try:
            dt = dt.replace(year=year - 1)
            inferred = True
        except ValueError:
            return None, False
    return dt, inferred


def parse_timestamp_text(text: str, reference: datetime | None = None) -> tuple[datetime | None, bool]:
    if not text:
        return None, False
    raw = text.strip()
    if re.match(r"^[A-Z][a-z]{2}\s+\d", raw):
        return parse_rfc3164(raw, reference)
    value = raw
    if value.endswith("Z"):
        value = value[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(value)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return dt.astimezone(UTC), False
    except ValueError:
        pass
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y/%m/%d %H:%M:%S"):
        try:
            return datetime.strptime(raw, fmt).replace(tzinfo=UTC), False
        except ValueError:
            continue
    return None, False


def iso(dt: datetime | None) -> str | None:
    return iso_utc(dt) if dt else None


# ---------- syslog envelope ----------

RFC3164_RE = re.compile(
    r"^(?P<ts>(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
    r"\s+(?P<host>\S+)\s+(?P<rest>.*)$"
)
RFC5424_RE = re.compile(
    r"^<\d+>(?P<ver>\d+)\s+(?P<ts>\S+)\s+(?P<host>\S+)\s+(?P<app>\S+)\s+"
    r"(?P<procid>\S+)\s+(?P<msgid>\S+)\s+(?P<sd>-|(?:\[.*?\])+)(?:\s+(?P<msg>.*))?$"
)
ISO_LINE_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
    r"\s+(?P<host>\S+)\s+(?P<rest>.*)$"
)
PROGRAM_RE = re.compile(r"^(?P<program>[A-Za-z0-9_./-]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<message>.*)$")


@dataclass
class Envelope:
    ts: str | None
    ts_raw: str | None
    host: str | None
    program: str | None
    pid: str | None
    message: str
    inferred_year: bool = False


def parse_envelope(text: str, reference: datetime | None = None) -> Envelope | None:
    ts_text = None
    host = None
    rest = None
    program = None
    pid = None
    message = None
    inferred = False

    match = RFC5424_RE.match(text)
    if match:
        ts_text = match.group("ts")
        if ts_text == "-":
            ts_text = None
        host = None if match.group("host") == "-" else match.group("host")
        app = None if match.group("app") == "-" else match.group("app")
        procid = match.group("procid")
        message = (match.group("msg") or "").strip()
        prog_match = PROGRAM_RE.match(f"{app}: {message}") if app else None
        if prog_match:
            program, pid, message = prog_match.group("program"), prog_match.group("pid"), prog_match.group("message")
        else:
            program = app
            pid = None if procid == "-" else procid
    else:
        match = RFC3164_RE.match(text) or ISO_LINE_RE.match(text)
        if match:
            ts_text = match.group("ts")
            host = match.group("host")
            rest = match.group("rest")
        else:
            rest = text
        prog_match = PROGRAM_RE.match(rest)
        if prog_match:
            program = prog_match.group("program")
            pid = prog_match.group("pid")
            message = prog_match.group("message")
        else:
            message = rest

    dt, inferred = parse_timestamp_text(ts_text, reference) if ts_text else (None, False)
    if ts_text and dt is None:
        # Timestamp ilegible: conservar el texto pero marcar error de parseo.
        return None
    return Envelope(
        ts=iso(dt),
        ts_raw=ts_text,
        host=host,
        program=program,
        pid=pid,
        message=message,
        inferred_year=inferred,
    )


# ---------- message classifiers ----------

SUDO_FULL_RE = re.compile(
    r"^\s*(?P<user>[\w.-]+)\s*:\s*TTY=(?P<tty>\S*)\s*;\s*PWD=(?P<pwd>\S*)\s*;\s*"
    r"USER=(?P<target_user>\S*)\s*;\s*COMMAND=(?P<command>.+)$"
)

SSHD_ACCEPTED_RE = re.compile(
    r"Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)
SSHD_FAILED_RE = re.compile(
    r"Failed (?P<method>\S+) for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)
SSHD_INVALID_RE = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>\S+)(?: port (?P<port>\d+))?")
SSHD_DISCONNECT_RE = re.compile(
    r"Disconnected from (?:authenticating user|user) (?P<user>\S+) (?P<ip>\S+) port (?P<port>\d+)"
)
SSHD_SESSION_RE = re.compile(r"session (?P<what>opened|closed) for user (?P<user>[^\s(]+)")
SU_PAM_RE = re.compile(
    r"pam_unix\(su(?:-l)?:session\): session (?P<what>opened|closed) for user (?P<user>\S+) by (?P<actor>[^\s(]+)"
)
SU_SUCCESS_RE = re.compile(r"Successful su for (?P<target>\S+) by (?P<actor>\S+)")
SU_FAILED_RE = re.compile(r"FAILED su for (?P<target>\S+) by (?P<actor>\S+)")
PAM_AUTH_FAIL_RE = re.compile(
    r"authentication failure;.*?(?:rhost=(?P<rhost>\S+))?.*?(?:user=(?P<user>\S+))?$"
)


def classify_message(message: str, program: str | None = None) -> dict[str, Any]:
    prog = (program or "").strip().lower()
    msg = message.strip()
    attrs: dict[str, Any] = {}
    if program:
        attrs["program"] = program
    parsed: dict[str, Any] = {
        "action": "syslog",
        "user": None,
        "target": None,
        "status": None,
        "attrs": attrs,
    }

    # sudo (syslog / journald / auth)
    candidate = msg
    if prog == "sudo" or msg.lower().startswith("sudo:"):
        candidate = re.sub(r"^sudo:\s*", "", msg, flags=re.IGNORECASE)
        match = SUDO_FULL_RE.match(candidate)
        if match:
            attrs.update(
                {
                    "command": match.group("command"),
                    "target_user": match.group("target_user"),
                    "tty": match.group("tty"),
                    "pwd": match.group("pwd"),
                }
            )
            return {
                "action": "sudo_command",
                "user": match.group("user"),
                "target": match.group("command"),
                "status": "success",
                "attrs": attrs,
            }
        if re.search(r"incorrect password|authentication failure|not allowed", candidate, re.I):
            return {
                "action": "sudo_failed",
                "user": None,
                "target": candidate,
                "status": "failure",
                "attrs": attrs,
            }

    # sshd
    if prog in ("sshd", "dropbear", "") or " sshd[" in f" {prog}":
        match = SSHD_ACCEPTED_RE.search(msg)
        if match:
            attrs.update(
                {
                    "source_ip": match.group("ip"),
                    "port": int(match.group("port")),
                    "method": match.group("method"),
                }
            )
            return {
                "action": "ssh_accepted",
                "user": match.group("user"),
                "target": match.group("ip"),
                "status": "success",
                "attrs": attrs,
            }
        match = SSHD_FAILED_RE.search(msg)
        if match:
            attrs.update(
                {
                    "source_ip": match.group("ip"),
                    "port": int(match.group("port")),
                    "method": match.group("method"),
                }
            )
            return {
                "action": "ssh_failed",
                "user": match.group("user"),
                "target": match.group("ip"),
                "status": "failure",
                "attrs": attrs,
            }
        match = SSHD_INVALID_RE.search(msg)
        if match:
            attrs["source_ip"] = match.group("ip")
            if match.group("port"):
                attrs["port"] = int(match.group("port"))
            return {
                "action": "ssh_invalid_user",
                "user": match.group("user"),
                "target": match.group("ip"),
                "status": "failure",
                "attrs": attrs,
            }
        match = SSHD_SESSION_RE.search(msg)
        if match:
            return {
                "action": "session_opened" if match.group("what") == "opened" else "session_closed",
                "user": match.group("user"),
                "target": match.group("user"),
                "status": "success",
                "attrs": attrs,
            }
        match = SSHD_DISCONNECT_RE.search(msg)
        if match:
            attrs.update(
                {
                    "source_ip": match.group("ip"),
                    "port": int(match.group("port")),
                }
            )
            return {
                "action": "ssh_disconnected",
                "user": match.group("user"),
                "target": match.group("ip"),
                "status": "info",
                "attrs": attrs,
            }
        if "authentication failure" in msg.lower():
            match = re.search(r"rhost=(?P<rhost>\S+)", msg)
            match_u = re.search(r"\buser=(?P<user>\S+)", msg)
            if match:
                attrs["source_ip"] = match.group("rhost")
            return {
                "action": "auth_failure",
                "user": match_u.group("user") if match_u else None,
                "target": attrs.get("source_ip"),
                "status": "failure",
                "attrs": attrs,
            }

    # su
    match = SU_SUCCESS_RE.search(msg)
    if match:
        return {
            "action": "su_success",
            "user": match.group("actor"),
            "target": match.group("target"),
            "status": "success",
            "attrs": attrs,
        }
    match = SU_FAILED_RE.search(msg)
    if match:
        return {
            "action": "su_failed",
            "user": match.group("actor"),
            "target": match.group("target"),
            "status": "failure",
            "attrs": attrs,
        }
    match = SU_PAM_RE.search(msg)
    if match:
        return {
            "action": "su_session_open" if match.group("what") == "opened" else "su_session_close",
            "user": match.group("actor"),
            "target": match.group("user"),
            "status": "success",
            "attrs": attrs,
        }
    if "authentication failure" in msg.lower():
        rhost = re.search(r"rhost=(?P<v>\S+)", msg)
        user = re.search(r"\buser=(?P<v>\S+)", msg)
        if rhost:
            attrs["source_ip"] = rhost.group("v")
        return {
            "action": "auth_failure",
            "user": user.group("v") if user else None,
            "target": rhost.group("v") if rhost else None,
            "status": "failure",
            "attrs": attrs,
        }
    return parsed


def make_line_event(
    *,
    line_no: int,
    offset: int,
    line_sha: str,
    raw: str,
    parser: str,
    parsed: bool,
    error: str | None = None,
    ts: str | None = None,
    ts_raw: str | None = None,
    host: str | None = None,
    user: str | None = None,
    action: str | None = None,
    target: str | None = None,
    status: str | None = None,
    attrs: dict[str, Any] | None = None,
) -> ParsedEvent:
    return ParsedEvent(
        line_no=line_no,
        byte_offset=offset,
        line_sha256=line_sha,
        raw=raw,
        parsed=parsed,
        ts=ts,
        ts_raw=ts_raw,
        host=host,
        user=user,
        action=action,
        target=target,
        status=status,
        attrs=attrs or {},
        parser=parser,
        parse_error=error,
    )


def event_from_envelope(
    env: Envelope, *, line_no: int, offset: int, line_sha: str, raw: str, parser: str
) -> ParsedEvent:
    info = classify_message(env.message, env.program)
    attrs = info["attrs"]
    if env.program:
        attrs["program"] = env.program
    if env.pid:
        attrs["pid"] = env.pid
    if env.inferred_year:
        attrs["ts_year_inferred"] = True
    return make_line_event(
        line_no=line_no,
        offset=offset,
        line_sha=line_sha,
        raw=raw,
        parser=parser,
        parsed=True,
        ts=env.ts,
        ts_raw=env.ts_raw,
        host=env.host,
        user=info["user"],
        action=info["action"],
        target=info["target"],
        status=info["status"],
        attrs=attrs,
    )


def parse_syslog_lines(data: bytes, parser: str, reference: datetime | None = None) -> list[ParsedEvent]:
    events: list[ParsedEvent] = []
    for line_no, offset, _raw_bytes, text, line_sha in iter_lines(data):
        if not text.strip():
            continue
        env = parse_envelope(text, reference)
        if env is None:
            events.append(
                make_line_event(
                    line_no=line_no,
                    offset=offset,
                    line_sha=line_sha,
                    raw=text,
                    parser=parser,
                    parsed=False,
                    error="Línea syslog sin marca de tiempo reconocible",
                )
            )
            continue
        events.append(
            event_from_envelope(env, line_no=line_no, offset=offset, line_sha=line_sha, raw=text, parser=parser)
        )
    return events


def make_unparsed(
    line_no: int, offset: int, line_sha: str, raw: str, parser: str, error: str
) -> ParsedEvent:
    return make_line_event(
        line_no=line_no,
        offset=offset,
        line_sha=line_sha,
        raw=raw,
        parser=parser,
        parsed=False,
        error=error[:300],
    )


# re-export for convenience in tests
__all__ = [
    "Envelope",
    "LineRef",
    "ParsedEvent",
    "classify_message",
    "event_from_envelope",
    "iter_lines",
    "make_line_event",
    "make_unparsed",
    "parse_envelope",
    "parse_rfc3164",
    "parse_syslog_lines",
    "parse_timestamp_text",
    "sha256_text",
]
