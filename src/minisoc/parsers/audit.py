from __future__ import annotations

import re
from collections import OrderedDict
from datetime import UTC, datetime
from typing import Any

from ..util import sha256_text
from .common import (
    LineRef,
    ParsedEvent,
    iter_lines,
    make_unparsed,
)

KV_RE = re.compile(r'(\w+)=("(?:[^"\\]|\\.)*"|\S+)')
AUDIT_MSG_RE = re.compile(r"audit\((?P<epoch>\d+(?:\.\d+)?):(?P<serial>\d+)\)")
SYSCALL_RE = re.compile(r"syscall=(?P<num>-?\d+)")

SYSCALL_NAMES = {
    0: "read",
    1: "write",
    2: "open",
    3: "close",
    4: "stat",
    5: "fstat",
    6: "lstat",
    8: "lseek",
    9: "mmap",
    10: "mprotect",
    11: "munmap",
    16: "ioctl",
    21: "access",
    22: "pipe",
    32: "dup",
    33: "dup2",
    41: "socket",
    42: "connect",
    43: "accept",
    44: "sendto",
    45: "recvfrom",
    46: "sendmsg",
    47: "recvmsg",
    49: "bind",
    50: "listen",
    56: "clone",
    57: "fork",
    58: "vfork",
    59: "execve",
    60: "exit",
    61: "wait4",
    62: "kill",
    72: "fcntl",
    78: "getdents",
    80: "chdir",
    82: "rename",
    83: "mkdir",
    84: "rmdir",
    85: "creat",
    87: "unlink",
    88: "symlink",
    89: "readlink",
    90: "chmod",
    91: "fchmod",
    92: "chown",
    93: "fchown",
    257: "openat",
    258: "mkdirat",
    259: "mknodat",
    260: "fchownat",
    261: "futimesat",
    262: "newfstatat",
    263: "unlinkat",
    264: "renameat",
    265: "linkat",
    266: "symlinkat",
    267: "readlinkat",
    268: "fchmodat",
    269: "faccessat",
    288: "accept4",
    292: "dup3",
    293: "pipe2",
    316: "renameat2",
    322: "execveat",
    332: "statx",
    439: "faccessat2",
}


def _clean(value: str | None) -> str | None:
    if value is None:
        return None
    if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        value = value[1:-1]
    return value


def _parse_kv(text: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    for match in KV_RE.finditer(text):
        key = match.group(1)
        value = _clean(match.group(2))
        if key not in fields:
            fields[key] = value or ""
    return fields


def _parse_line(text: str) -> tuple[dict[str, str] | None, str | None]:
    if "type=" not in text or "msg=" not in text:
        return None, "Registro auditd sin type/msg"
    key_part = text.split(":", 1)[0]
    fields = _parse_kv(key_part) if False else _parse_kv(text)
    if "type" not in fields:
        return None, "Registro auditd sin type"
    return fields, None


def _audit_timestamp(fields: dict[str, str]) -> tuple[str | None, str | None, str | None]:
    raw_msg = fields.get("msg", "")
    match = AUDIT_MSG_RE.search(raw_msg)
    if not match:
        return None, None, None
    epoch = float(match.group("epoch"))
    serial = match.group("serial")
    try:
        dt = datetime.fromtimestamp(epoch, tz=UTC).replace(microsecond=0)
        return dt.isoformat().replace("+00:00", "Z"), str(epoch), serial
    except (ValueError, OverflowError, OSError):
        return None, None, serial


def _user_from_fields(fields: dict[str, str]) -> str | None:
    uid = fields.get("uid")
    if uid is None:
        return None
    if uid == "0":
        return "root"
    if uid.isdigit():
        return f"uid:{uid}"
    return uid


def parse(data: bytes, reference: datetime | None = None) -> list[ParsedEvent]:
    records: OrderedDict[str, list[tuple[int, int, str, str, dict[str, str]]]] = OrderedDict()
    synthetics: list[ParsedEvent] = []

    for line_no, offset, _raw_bytes, text, line_sha in iter_lines(data):
        if not text.strip():
            continue
        fields, error = _parse_line(text)
        if error or fields is None:
            synthetics.append(make_unparsed(line_no, offset, line_sha, text, "audit", error or "inválido"))
            continue
        _ts, _epoch_raw, serial = _audit_timestamp(fields)
        key = serial or f"line-{line_no}"
        records.setdefault(key, []).append((line_no, offset, text, line_sha, fields))

    events: list[ParsedEvent] = list(synthetics)
    for serial, items in records.items():
        fields_list = [item[4] for item in items]
        syscall_record = next((f for f in fields_list if f.get("type", "").upper() == "SYSCALL"), None)
        base = syscall_record or fields_list[0]
        ts, _epoch_raw, serial_from_msg = _audit_timestamp(base)
        raw_lines = [item[2] for item in items]
        raw = "\n".join(raw_lines)
        first_line, first_offset = items[0][0], items[0][1]
        line_refs = [LineRef(item[0], item[1], item[3]) for item in items]
        line_sha = sha256_text(raw)

        syscall_num = base.get("syscall")
        if syscall_num is None and syscall_record:
            match = SYSCALL_RE.search(" ".join(f"{k}={v}" for k, v in base.items()))
            if match:
                syscall_num = match.group("num")
        syscall_name = None
        if syscall_num is not None:
            try:
                syscall_name = SYSCALL_NAMES.get(int(syscall_num), f"syscall_{syscall_num}")
            except ValueError:
                syscall_name = None

        paths: list[str] = []
        for fields in fields_list:
            if fields.get("type", "").upper() in {"PATH", "NAME", "CWD"}:
                name = fields.get("name")
                if name and name not in paths:
                    paths.append(name)
        target = paths[0] if paths else None
        if syscall_name in {"execve", "execveat"}:
            exe = base.get("exe")
            proctitle = next((f.get("proctitle") for f in fields_list if f.get("type") == "PROCTITLE"), None)
            target = exe or proctitle or target
        if syscall_name in {"connect", "sendto", "socket", "bind"}:
            saddr = next((f.get("saddr") for f in fields_list if f.get("saddr")), None)
            if saddr:
                target = saddr

        args: dict[str, str] = {}
        for fields in fields_list:
            if fields.get("type", "").upper() == "EXECVE":
                for k, v in fields.items():
                    if re.fullmatch(r"a\d+", k):
                        args[k] = v
        attrs: dict[str, Any] = {
            "serial": serial_from_msg or serial,
            "syscall": int(syscall_num) if syscall_num and syscall_num.lstrip("-").isdigit() else syscall_num,
            "syscall_name": syscall_name,
            "record_types": sorted({f.get("type", "") for f in fields_list}),
            "paths": paths,
        }
        for key in ("comm", "exe", "key", "uid", "auid", "euid", "gid", "pid", "ppid", "tty", "ses", "arch", "success"):
            value = base.get(key)
            if value not in (None, ""):
                attrs[key] = value
        if args:
            attrs["args"] = args

        action = f"audit_{syscall_name}" if syscall_name else f"audit_{str(base.get('type', 'event')).lower()}"
        status = {"yes": "success", "no": "failure"}.get(str(base.get("success", "")).lower())
        user = _user_from_fields(base)
        parsed = bool(syscall_record or base.get("type"))
        parse_error = None if syscall_record else "Registro auditd sin SYSCALL; se conserva como evento"
        events.append(
            ParsedEvent(
                line_no=first_line,
                byte_offset=first_offset,
                line_sha256=line_sha,
                raw=raw,
                parsed=parsed,
                ts=ts,
                ts_raw=base.get("msg"),
                host=base.get("hostname"),
                user=user,
                action=action,
                target=target,
                status=status,
                attrs=attrs,
                parser="audit",
                parse_error=parse_error,
                line_refs=line_refs,
            )
        )

    events.sort(key=lambda e: (e.line_no, e.byte_offset))
    return events
