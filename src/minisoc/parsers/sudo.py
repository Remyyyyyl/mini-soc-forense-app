from __future__ import annotations

import re
from datetime import datetime

from .common import (
    SUDO_FULL_RE,
    ParsedEvent,
    classify_message,
    event_from_envelope,
    iter_lines,
    make_line_event,
    make_unparsed,
    parse_envelope,
)

BARE_SUDO_RE = re.compile(
    r"^(?P<user>[A-Za-z_][\w.-]*)\[(?P<pid>\d+)\]:\s*(?P<command>.+)$"
)


def parse(data: bytes, reference: datetime | None = None) -> list[ParsedEvent]:
    events: list[ParsedEvent] = []
    for line_no, offset, _raw_bytes, text, line_sha in iter_lines(data):
        if not text.strip():
            continue
        # 1) Línea con envoltura syslog (RFC3164/ISO/RFC5424)
        env = parse_envelope(text, reference)
        if env is not None and (env.program or "").lower() == "sudo":
            events.append(
                event_from_envelope(
                    env, line_no=line_no, offset=offset, line_sha=line_sha, raw=text, parser="sudo"
                )
            )
            continue
        # 2) "sudo: user : TTY=... ; PWD=... ; USER=... ; COMMAND=..."
        candidate = re.sub(r"^sudo:\s*", "", text.strip(), flags=re.IGNORECASE)
        match = SUDO_FULL_RE.match(candidate)
        if match:
            attrs = {
                "command": match.group("command"),
                "target_user": match.group("target_user"),
                "tty": match.group("tty"),
                "pwd": match.group("pwd"),
            }
            events.append(
                make_line_event(
                    line_no=line_no,
                    offset=offset,
                    line_sha=line_sha,
                    raw=text,
                    parser="sudo",
                    parsed=True,
                    user=match.group("user"),
                    action="sudo_command",
                    target=match.group("command"),
                    status="success",
                    attrs=attrs,
                )
            )
            continue
        # 3) "user[pid]: command"
        match = BARE_SUDO_RE.match(text.strip())
        if match:
            attrs = {"command": match.group("command"), "pid": match.group("pid")}
            events.append(
                make_line_event(
                    line_no=line_no,
                    offset=offset,
                    line_sha=line_sha,
                    raw=text,
                    parser="sudo",
                    parsed=True,
                    user=match.group("user"),
                    action="sudo_command",
                    target=match.group("command"),
                    status="success",
                    attrs=attrs,
                )
            )
            continue
        # 4) Mensaje sudo clasificable sin envoltura (p. ej. con timestamp raro)
        info = classify_message(text, "sudo")
        if info["action"] == "sudo_command":
            events.append(
                make_line_event(
                    line_no=line_no,
                    offset=offset,
                    line_sha=line_sha,
                    raw=text,
                    parser="sudo",
                    parsed=True,
                    user=info["user"],
                    action=info["action"],
                    target=info["target"],
                    status=info["status"],
                    attrs=info["attrs"],
                )
            )
            continue
        events.append(
            make_unparsed(line_no, offset, line_sha, text, "sudo", "Línea sudo no reconocida")
        )
    return events
