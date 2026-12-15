from __future__ import annotations

import json
from datetime import UTC, datetime

from .common import (
    ParsedEvent,
    classify_message,
    iter_lines,
    make_line_event,
    make_unparsed,
)


def _decode_message(value) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        try:
            return bytes(int(v) for v in value).decode("utf-8", "replace")
        except Exception:  # noqa: BLE001
            return str(value)
    if value is None:
        return ""
    return str(value)


def parse(data: bytes, reference: datetime | None = None) -> list[ParsedEvent]:
    events: list[ParsedEvent] = []
    for line_no, offset, _raw_bytes, text, line_sha in iter_lines(data):
        if not text.strip():
            continue
        try:
            obj = json.loads(text)
        except json.JSONDecodeError as exc:
            events.append(
                make_unparsed(line_no, offset, line_sha, text, "journald", f"JSON inválido: {exc}")
            )
            continue
        if not isinstance(obj, dict):
            events.append(
                make_unparsed(line_no, offset, line_sha, text, "journald", "El registro no es un objeto")
            )
            continue
        ts = None
        ts_raw = None
        raw_us = obj.get("__REALTIME_TIMESTAMP") or obj.get("_SOURCE_REALTIME_TIMESTAMP")
        if raw_us is not None:
            try:
                ts_dt = datetime.fromtimestamp(int(str(raw_us)) / 1_000_000, tz=UTC)
                ts = ts_dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")
                ts_raw = str(raw_us)
            except (ValueError, OverflowError, OSError):
                ts = None
        host = obj.get("_HOSTNAME") or obj.get("HOSTNAME")
        program = obj.get("SYSLOG_IDENTIFIER") or obj.get("_COMM") or obj.get("_SYSTEMD_UNIT")
        message = _decode_message(obj.get("MESSAGE"))
        info = classify_message(message, program)
        attrs = dict(info["attrs"])
        attrs["message"] = message[:2000]
        for key in ("_SYSTEMD_UNIT", "_COMM", "_PID", "PRIORITY", "_UID", "_TRANSPORT"):
            if key in obj and obj[key] not in (None, ""):
                attrs[key.lstrip("_").lower()] = obj[key]
        attrs["identifier"] = program
        events.append(
            make_line_event(
                line_no=line_no,
                offset=offset,
                line_sha=line_sha,
                raw=text,
                parser="journald",
                parsed=True,
                ts=ts,
                ts_raw=ts_raw,
                host=host,
                user=info["user"],
                action=info["action"],
                target=info["target"],
                status=info["status"],
                attrs=attrs,
            )
        )
    return events
