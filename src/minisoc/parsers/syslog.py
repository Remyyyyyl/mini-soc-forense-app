from __future__ import annotations

from datetime import datetime

from .common import ParsedEvent, parse_syslog_lines


def parse(data: bytes, reference: datetime | None = None, parser: str = "syslog") -> list[ParsedEvent]:
    return parse_syslog_lines(data, parser=parser, reference=reference)
