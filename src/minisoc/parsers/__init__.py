from __future__ import annotations

from datetime import datetime

from . import audit, journald, sudo, syslog
from .common import LineRef, ParsedEvent

__all__ = ["LineRef", "ParsedEvent", "parse_evidence", "KINDS"]

KINDS = ("auth", "sudo", "audit", "journald", "syslog")


def parse_evidence(
    kind: str, data: bytes, reference: datetime | None = None
) -> list[ParsedEvent]:
    kind = (kind or "").lower()
    if kind == "auth":
        return syslog.parse(data, reference=reference, parser="auth")
    if kind == "syslog":
        return syslog.parse(data, reference=reference, parser="syslog")
    if kind == "sudo":
        return sudo.parse(data, reference=reference)
    if kind == "audit":
        return audit.parse(data, reference=reference)
    if kind == "journald":
        return journald.parse(data, reference=reference)
    raise ValueError(f"Tipo de fuente no soportado: {kind}")
