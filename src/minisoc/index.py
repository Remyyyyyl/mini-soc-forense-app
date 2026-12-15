from __future__ import annotations

import json
import re
import sqlite3
from typing import Any

from .config import Settings
from .errors import NotFoundError, ValidationError
from .parsers import parse_evidence
from .rules import SEVERITY_RANK, evaluate_rules, load_rules
from .store import CaseStore
from .util import iso_utc, parse_iso, utcnow

TRIAGE_STATUSES = ("new", "reviewing", "confirmed", "false_positive")
TRIAGE_LABELS = {
    "new": "Nuevo",
    "reviewing": "En revisión",
    "confirmed": "Confirmado",
    "false_positive": "Falso positivo",
}

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
  key TEXT PRIMARY KEY,
  value TEXT
);
CREATE TABLE IF NOT EXISTS cases (
  case_id TEXT PRIMARY KEY,
  title TEXT NOT NULL,
  description TEXT,
  created_at TEXT,
  created_by TEXT,
  ruleset_hash TEXT,
  synced_at TEXT
);
CREATE TABLE IF NOT EXISTS evidence (
  case_id TEXT NOT NULL,
  evidence_id TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  filename TEXT NOT NULL,
  source_kind TEXT NOT NULL,
  size INTEGER,
  acquired_at TEXT,
  acquired_by TEXT,
  notes TEXT,
  PRIMARY KEY (case_id, evidence_id)
);
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  case_id TEXT NOT NULL,
  evidence_id TEXT NOT NULL,
  seq INTEGER NOT NULL,
  line_no INTEGER NOT NULL,
  byte_offset INTEGER NOT NULL,
  line_sha256 TEXT NOT NULL,
  line_refs TEXT NOT NULL,
  raw TEXT NOT NULL,
  source_kind TEXT NOT NULL,
  parsed INTEGER NOT NULL DEFAULT 0,
  ts_utc TEXT,
  ts_raw TEXT,
  host TEXT,
  user TEXT,
  action TEXT,
  target TEXT,
  status TEXT,
  attrs TEXT NOT NULL DEFAULT '{}',
  parser TEXT,
  parse_error TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_case ON events(case_id);
CREATE INDEX IF NOT EXISTS idx_events_case_ev ON events(case_id, evidence_id);
CREATE INDEX IF NOT EXISTS idx_events_case_ts ON events(case_id, ts_utc);
CREATE VIRTUAL TABLE IF NOT EXISTS events_fts USING fts5(
  raw, user, action, target, tokenize='unicode61'
);
CREATE TABLE IF NOT EXISTS findings (
  id TEXT NOT NULL,
  case_id TEXT NOT NULL,
  rule_id TEXT NOT NULL,
  rule_version INTEGER NOT NULL,
  title TEXT NOT NULL,
  severity TEXT NOT NULL,
  description TEXT,
  explanation TEXT,
  event_ids TEXT NOT NULL,
  evidence_ids TEXT NOT NULL,
  first_ts TEXT,
  sort_key INTEGER,
  PRIMARY KEY (case_id, id)
);
CREATE INDEX IF NOT EXISTS idx_findings_case ON findings(case_id, severity);
CREATE TABLE IF NOT EXISTS finding_state (
  case_id TEXT NOT NULL,
  finding_id TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'new',
  updated_by TEXT,
  updated_at TEXT,
  PRIMARY KEY (case_id, finding_id)
);
CREATE TABLE IF NOT EXISTS notes (
  ledger_seq INTEGER PRIMARY KEY,
  case_id TEXT NOT NULL,
  finding_id TEXT,
  actor TEXT,
  ts TEXT,
  body TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_notes_case ON notes(case_id, finding_id);
"""


def _event_from_row(row: sqlite3.Row) -> dict[str, Any]:
    event = dict(row)
    event["parsed"] = bool(event.get("parsed"))
    try:
        event["attrs"] = json.loads(event.get("attrs") or "{}")
    except json.JSONDecodeError:
        event["attrs"] = {}
    try:
        event["line_refs"] = json.loads(event.get("line_refs") or "[]")
    except json.JSONDecodeError:
        event["line_refs"] = []
    return event


class IndexDB:
    def __init__(self, settings: Settings, store: CaseStore | None = None):
        self.settings = settings
        self.store = store or CaseStore(settings)
        self._init_schema()

    def connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.settings.index_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    def _init_schema(self) -> None:
        conn = self.connect()
        try:
            conn.executescript(SCHEMA)
            conn.commit()
        finally:
            conn.close()

    # ---------- build / sync ----------
    def rebuild_all(self) -> None:
        case_ids = self.store.list_case_ids()
        for case_id in case_ids:
            self.sync_case(case_id)
        conn = self.connect()
        try:
            rows = conn.execute("SELECT case_id FROM cases").fetchall()
            existing = {r["case_id"] for r in rows}
            for stale in existing - set(case_ids):
                self._delete_case_rows(conn, stale)
            conn.commit()
        finally:
            conn.close()

    def _delete_case_rows(self, conn: sqlite3.Connection, case_id: str) -> None:
        conn.execute(
            "DELETE FROM events_fts WHERE rowid IN (SELECT id FROM events WHERE case_id = ?)",
            (case_id,),
        )
        for table in ("events", "findings", "finding_state", "notes", "evidence", "cases"):
            conn.execute(f"DELETE FROM {table} WHERE case_id = ?", (case_id,))

    def sync_case(self, case_id: str) -> None:
        case = self.store.get_case(case_id)
        entries = self.store.read_ledger(case_id)
        ruleset = load_rules(self.settings.rules_file)
        conn = self.connect()
        try:
            self._delete_case_rows(conn, case_id)
            conn.execute(
                "INSERT INTO cases(case_id, title, description, created_at, created_by, ruleset_hash, synced_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    case.get("id"),
                    case.get("title"),
                    case.get("description"),
                    case.get("created_at"),
                    case.get("created_by"),
                    ruleset.hash,
                    iso_utc(utcnow()),
                ),
            )
            evidence_rows: list[dict[str, Any]] = []
            for entry in entries:
                action = entry.get("action")
                payload = entry.get("payload") or {}
                if action == "EVIDENCE_INGESTED":
                    row = {
                        "case_id": case_id,
                        "evidence_id": payload.get("evidence_id"),
                        "sha256": payload.get("sha256"),
                        "filename": payload.get("filename"),
                        "source_kind": payload.get("source_kind"),
                        "size": payload.get("size"),
                        "acquired_at": payload.get("acquired_at") or entry.get("ts"),
                        "acquired_by": entry.get("actor"),
                        "notes": payload.get("notes") or "",
                    }
                    evidence_rows.append(row)
                    conn.execute(
                        "INSERT OR REPLACE INTO evidence(case_id, evidence_id, sha256, filename, source_kind, size, acquired_at, acquired_by, notes) "
                        "VALUES (:case_id, :evidence_id, :sha256, :filename, :source_kind, :size, :acquired_at, :acquired_by, :notes)",
                        row,
                    )
                elif action == "NOTE_ADDED":
                    finding_id = payload.get("finding_id") or None
                    conn.execute(
                        "INSERT OR REPLACE INTO notes(ledger_seq, case_id, finding_id, actor, ts, body) "
                        "VALUES (?, ?, ?, ?, ?, ?)",
                        (
                            entry.get("seq"),
                            case_id,
                            finding_id,
                            entry.get("actor"),
                            entry.get("ts"),
                            str(payload.get("body") or ""),
                        ),
                    )
                elif action == "TRIAGE_SET":
                    finding_id = payload.get("finding_id")
                    status = payload.get("status")
                    if finding_id and status in TRIAGE_STATUSES:
                        conn.execute(
                            "INSERT INTO finding_state(case_id, finding_id, status, updated_by, updated_at) "
                            "VALUES (?, ?, ?, ?, ?) ON CONFLICT(case_id, finding_id) DO UPDATE SET "
                            "status = excluded.status, updated_by = excluded.updated_by, updated_at = excluded.updated_at",
                            (case_id, finding_id, status, entry.get("actor"), entry.get("ts")),
                        )

            # Parsear cada evidencia y poblar eventos + FTS
            for ev in evidence_rows:
                blob = self.store.blobs_dir(case_id) / str(ev["sha256"])
                if not blob.is_file():
                    continue
                data = blob.read_bytes()
                try:
                    reference = parse_iso(str(ev["acquired_at"])) if ev.get("acquired_at") else None
                except ValueError:
                    reference = None
                try:
                    parsed_events = parse_evidence(ev["source_kind"], data, reference=reference)
                except Exception as exc:  # noqa: BLE001
                    # No debería ocurrir; se registra un evento crudo para no perder la evidencia.
                    parsed_events = []
                    conn.execute(
                        "INSERT INTO events(case_id, evidence_id, seq, line_no, byte_offset, line_sha256, line_refs, raw, source_kind, parsed, parser, parse_error) "
                        "VALUES (?, ?, 1, 1, 0, ?, '[]', ?, ?, 0, 'error', ?)",
                        (
                            case_id,
                            ev["evidence_id"],
                            ev["sha256"],
                            f"[Error al parsear evidencia: {exc}]",
                            ev["source_kind"],
                            str(exc)[:300],
                        ),
                    )
                for seq, event in enumerate(parsed_events, start=1):
                    cur = conn.execute(
                        "INSERT INTO events(case_id, evidence_id, seq, line_no, byte_offset, line_sha256, line_refs, raw, source_kind, parsed, ts_utc, ts_raw, host, user, action, target, status, attrs, parser, parse_error) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (
                            case_id,
                            ev["evidence_id"],
                            seq,
                            event.line_no,
                            event.byte_offset,
                            event.line_sha256,
                            json.dumps(event.refs_json(), ensure_ascii=False),
                            event.raw,
                            ev["source_kind"],
                            1 if event.parsed else 0,
                            event.ts,
                            event.ts_raw,
                            event.host,
                            event.user,
                            event.action,
                            event.target,
                            event.status,
                            json.dumps(event.attrs, ensure_ascii=False, default=str),
                            event.parser,
                            event.parse_error,
                        ),
                    )
                    event_row_id = cur.lastrowid
                    conn.execute(
                        "INSERT INTO events_fts(rowid, raw, user, action, target) VALUES (?, ?, ?, ?, ?)",
                        (
                            event_row_id,
                            event.raw,
                            event.user or "",
                            event.action or "",
                            event.target or "",
                        ),
                    )

            # Evaluar reglas sobre los eventos indexados
            event_rows = conn.execute(
                "SELECT * FROM events WHERE case_id = ? ORDER BY id ASC", (case_id,)
            ).fetchall()
            events_for_rules = [_event_from_row(r) for r in event_rows]
            events_by_id = {e["id"]: e for e in events_for_rules}
            findings = evaluate_rules(case_id, events_for_rules, ruleset.rules)
            for finding in findings:
                first_ts = None
                event_ts = [
                    events_by_id[i].get("ts_utc")
                    for i in finding["event_ids"]
                    if i in events_by_id and events_by_id[i].get("ts_utc")
                ]
                if event_ts:
                    first_ts = min(event_ts)
                conn.execute(
                    "INSERT OR REPLACE INTO findings(id, case_id, rule_id, rule_version, title, severity, description, explanation, event_ids, evidence_ids, first_ts, sort_key) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        finding["id"],
                        case_id,
                        finding["rule_id"],
                        finding["rule_version"],
                        finding["title"],
                        finding["severity"],
                        finding["description"],
                        finding["explanation"],
                        json.dumps(finding["event_ids"]),
                        json.dumps(finding["evidence_ids"]),
                        first_ts,
                        SEVERITY_RANK.get(finding["severity"], 9),
                    ),
                )
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    # ---------- queries ----------
    def case_row(self, case_id: str) -> dict[str, Any]:
        conn = self.connect()
        try:
            row = conn.execute("SELECT * FROM cases WHERE case_id = ?", (case_id,)).fetchone()
            if not row:
                raise NotFoundError(f"Caso no indexado: {case_id}")
            return dict(row)
        finally:
            conn.close()

    def list_cases(self) -> list[dict[str, Any]]:
        conn = self.connect()
        try:
            rows = conn.execute(
                """
                SELECT c.*,
                  (SELECT COUNT(*) FROM evidence e WHERE e.case_id = c.case_id) AS evidence_count,
                  (SELECT COUNT(*) FROM events ev WHERE ev.case_id = c.case_id) AS event_count,
                  (SELECT COUNT(*) FROM findings f WHERE f.case_id = c.case_id) AS finding_count,
                  (SELECT COUNT(*) FROM findings f WHERE f.case_id = c.case_id AND f.severity = 'critical') AS critical_count,
                  (SELECT COUNT(*) FROM findings f WHERE f.case_id = c.case_id AND f.severity = 'high') AS high_count
                FROM cases c ORDER BY c.created_at DESC
                """
            ).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    def case_stats(self, case_id: str) -> dict[str, Any]:
        conn = self.connect()
        try:
            evidence_count = conn.execute(
                "SELECT COUNT(*) FROM evidence WHERE case_id = ?", (case_id,)
            ).fetchone()[0]
            event_count = conn.execute(
                "SELECT COUNT(*) FROM events WHERE case_id = ?", (case_id,)
            ).fetchone()[0]
            unparsed_count = conn.execute(
                "SELECT COUNT(*) FROM events WHERE case_id = ? AND parsed = 0", (case_id,)
            ).fetchone()[0]
            severity_counts = {s: 0 for s in SEVERITY_RANK}
            for row in conn.execute(
                "SELECT severity, COUNT(*) AS n FROM findings WHERE case_id = ? GROUP BY severity",
                (case_id,),
            ):
                severity_counts[row["severity"]] = row["n"]
            triage_counts = {s: 0 for s in TRIAGE_STATUSES}
            for row in conn.execute(
                "SELECT COALESCE(fs.status, 'new') AS status, COUNT(*) AS n "
                "FROM findings f LEFT JOIN finding_state fs "
                "ON fs.case_id = f.case_id AND fs.finding_id = f.id "
                "WHERE f.case_id = ? GROUP BY COALESCE(fs.status, 'new')",
                (case_id,),
            ):
                triage_counts[row["status"]] = row["n"]
            note_count = conn.execute(
                "SELECT COUNT(*) FROM notes WHERE case_id = ?", (case_id,)
            ).fetchone()[0]
            return {
                "evidence_count": evidence_count,
                "event_count": event_count,
                "unparsed_count": unparsed_count,
                "finding_count": sum(severity_counts.values()),
                "severity_counts": severity_counts,
                "triage_counts": triage_counts,
                "note_count": note_count,
            }
        finally:
            conn.close()

    def list_evidence(self, case_id: str) -> list[dict[str, Any]]:
        conn = self.connect()
        try:
            rows = conn.execute(
                """
                SELECT e.*,
                  (SELECT COUNT(*) FROM events ev WHERE ev.case_id = e.case_id AND ev.evidence_id = e.evidence_id) AS event_count,
                  (SELECT COUNT(*) FROM events ev WHERE ev.case_id = e.case_id AND ev.evidence_id = e.evidence_id AND ev.parsed = 0) AS unparsed_count
                FROM evidence e WHERE e.case_id = ? ORDER BY e.acquired_at ASC, e.evidence_id ASC
                """,
                (case_id,),
            ).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    def get_evidence(self, case_id: str, evidence_id: str) -> dict[str, Any]:
        conn = self.connect()
        try:
            row = conn.execute(
                "SELECT * FROM evidence WHERE case_id = ? AND evidence_id = ?",
                (case_id, evidence_id),
            ).fetchone()
            if not row:
                raise NotFoundError("Evidencia no encontrada")
            return dict(row)
        finally:
            conn.close()

    def _fts_query(self, q: str) -> str:
        tokens = re.findall(r"[^\W_]+", q, re.UNICODE)
        tokens = [t for t in tokens if len(t) >= 2][:8]
        if not tokens:
            return ""
        return " OR ".join(f"{t}*" for t in tokens)

    def list_events(
        self,
        case_id: str,
        *,
        q: str | None = None,
        user: str | None = None,
        source: str | None = None,
        action: str | None = None,
        evidence_id: str | None = None,
        line: int | None = None,
        finding_id: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> dict[str, Any]:
        conn = self.connect()
        try:
            where = ["ev.case_id = ?"]
            params: list[Any] = [case_id]
            join = ""
            if q:
                fts = self._fts_query(q)
                if fts:
                    join = "JOIN events_fts ON events_fts.rowid = ev.id"
                    where.append("events_fts MATCH ?")
                    params.append(fts)
                else:
                    where.append("(ev.raw LIKE ? OR ev.target LIKE ? OR ev.user LIKE ?)")
                    like = f"%{q}%"
                    params.extend([like, like, like])
            if user:
                where.append("ev.user = ?")
                params.append(user)
            if source:
                where.append("ev.source_kind = ?")
                params.append(source)
            if action:
                where.append("ev.action = ?")
                params.append(action)
            if evidence_id:
                where.append("ev.evidence_id = ?")
                params.append(evidence_id)
            if line is not None:
                where.append("ev.line_no = ?")
                params.append(line)
            if finding_id:
                frow = conn.execute(
                    "SELECT event_ids FROM findings WHERE case_id = ? AND id = ?",
                    (case_id, finding_id),
                ).fetchone()
                if not frow:
                    raise NotFoundError("Hallazgo no encontrado")
                ids = json.loads(frow["event_ids"] or "[]")
                if not ids:
                    return {"total": 0, "events": [], "limit": limit, "offset": offset}
                placeholders = ",".join("?" for _ in ids)
                where.append(f"ev.id IN ({placeholders})")
                params.extend(ids)
            where_sql = " AND ".join(where)
            try:
                total = conn.execute(
                    f"SELECT COUNT(*) FROM events ev {join} WHERE {where_sql}", params
                ).fetchone()[0]
                rows = conn.execute(
                    f"SELECT ev.* FROM events ev {join} WHERE {where_sql} ORDER BY ev.id ASC LIMIT ? OFFSET ?",
                    params + [limit, offset],
                ).fetchall()
            except sqlite3.OperationalError:
                # Búsqueda FTS inválida: degradar a LIKE sobre texto crudo
                like = f"%{q or ''}%"
                total = conn.execute(
                    "SELECT COUNT(*) FROM events ev WHERE ev.case_id = ? AND (ev.raw LIKE ? OR ev.target LIKE ? OR ev.user LIKE ?)",
                    (case_id, like, like, like),
                ).fetchone()[0]
                rows = conn.execute(
                    "SELECT ev.* FROM events ev WHERE ev.case_id = ? AND (ev.raw LIKE ? OR ev.target LIKE ? OR ev.user LIKE ?) ORDER BY ev.id ASC LIMIT ? OFFSET ?",
                    (case_id, like, like, like, limit, offset),
                ).fetchall()
            return {
                "total": total,
                "events": [_event_from_row(r) for r in rows],
                "limit": limit,
                "offset": offset,
            }
        finally:
            conn.close()

    def get_event(self, case_id: str, event_id: int) -> dict[str, Any]:
        conn = self.connect()
        try:
            row = conn.execute(
                "SELECT * FROM events WHERE case_id = ? AND id = ?", (case_id, event_id)
            ).fetchone()
            if not row:
                raise NotFoundError("Evento no encontrado")
            return _event_from_row(row)
        finally:
            conn.close()

    def get_event_by_line(self, case_id: str, evidence_id: str, line_no: int) -> dict[str, Any] | None:
        conn = self.connect()
        try:
            row = conn.execute(
                "SELECT * FROM events WHERE case_id = ? AND evidence_id = ? AND line_no = ? LIMIT 1",
                (case_id, evidence_id, line_no),
            ).fetchone()
            return _event_from_row(row) if row else None
        finally:
            conn.close()

    def event_filter_values(self, case_id: str) -> dict[str, list[str]]:
        conn = self.connect()
        try:
            users = [
                r[0]
                for r in conn.execute(
                    "SELECT DISTINCT user FROM events WHERE case_id = ? AND user IS NOT NULL ORDER BY user",
                    (case_id,),
                )
            ]
            sources = [
                r[0]
                for r in conn.execute(
                    "SELECT DISTINCT source_kind FROM events WHERE case_id = ? ORDER BY source_kind",
                    (case_id,),
                )
            ]
            actions = [
                r[0]
                for r in conn.execute(
                    "SELECT DISTINCT action FROM events WHERE case_id = ? AND action IS NOT NULL ORDER BY action",
                    (case_id,),
                )
            ]
            return {"users": users, "sources": sources, "actions": actions}
        finally:
            conn.close()

    def _finding_from_row(self, row: sqlite3.Row, notes_count: int = 0) -> dict[str, Any]:
        finding = dict(row)
        finding["event_ids"] = json.loads(finding.get("event_ids") or "[]")
        finding["evidence_ids"] = json.loads(finding.get("evidence_ids") or "[]")
        finding["status"] = finding.get("status") or "new"
        finding["status_label"] = TRIAGE_LABELS.get(finding["status"], finding["status"])
        finding["notes_count"] = notes_count
        return finding

    def list_findings(
        self,
        case_id: str,
        *,
        severity: str | None = None,
        status: str | None = None,
        rule_id: str | None = None,
    ) -> list[dict[str, Any]]:
        conn = self.connect()
        try:
            where = ["f.case_id = ?"]
            params: list[Any] = [case_id]
            if severity:
                where.append("f.severity = ?")
                params.append(severity)
            if status:
                where.append("COALESCE(fs.status, 'new') = ?")
                params.append(status)
            if rule_id:
                where.append("f.rule_id = ?")
                params.append(rule_id)
            rows = conn.execute(
                f"""
                SELECT f.*, COALESCE(fs.status, 'new') AS status,
                  fs.updated_by, fs.updated_at,
                  (SELECT COUNT(*) FROM notes n WHERE n.case_id = f.case_id AND n.finding_id = f.id) AS notes_count
                FROM findings f
                LEFT JOIN finding_state fs ON fs.case_id = f.case_id AND fs.finding_id = f.id
                WHERE {' AND '.join(where)}
                ORDER BY f.sort_key ASC, COALESCE(f.first_ts, '9999') ASC, f.id ASC
                """,
                params,
            ).fetchall()
            return [self._finding_from_row(r) for r in rows]
        finally:
            conn.close()

    def get_finding(self, case_id: str, finding_id: str) -> dict[str, Any]:
        conn = self.connect()
        try:
            row = conn.execute(
                """
                SELECT f.*, COALESCE(fs.status, 'new') AS status,
                  fs.updated_by, fs.updated_at
                FROM findings f
                LEFT JOIN finding_state fs ON fs.case_id = f.case_id AND fs.finding_id = f.id
                WHERE f.case_id = ? AND f.id = ?
                """,
                (case_id, finding_id),
            ).fetchone()
            if not row:
                raise NotFoundError("Hallazgo no encontrado")
            finding = self._finding_from_row(row)
            if finding["event_ids"]:
                placeholders = ",".join("?" for _ in finding["event_ids"])
                ev_rows = conn.execute(
                    f"SELECT * FROM events WHERE case_id = ? AND id IN ({placeholders}) ORDER BY id ASC",
                    [case_id] + finding["event_ids"],
                ).fetchall()
                finding["events"] = [_event_from_row(r) for r in ev_rows]
            else:
                finding["events"] = []
            finding["notes"] = self.list_notes(case_id, finding_id)
            return finding
        finally:
            conn.close()

    def list_notes(self, case_id: str, finding_id: str | None = None) -> list[dict[str, Any]]:
        conn = self.connect()
        try:
            if finding_id:
                rows = conn.execute(
                    "SELECT * FROM notes WHERE case_id = ? AND finding_id = ? ORDER BY ledger_seq ASC",
                    (case_id, finding_id),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM notes WHERE case_id = ? ORDER BY ledger_seq DESC", (case_id,)
                ).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    def resolve_ref(self, case_id: str, ref: str) -> dict[str, Any] | None:
        """Resuelve una cita 'finding:<id>' o 'event:<evidence_id>:<line_no>'."""
        conn = self.connect()
        try:
            if ref.startswith("finding:"):
                fid = ref.split(":", 1)[1]
                row = conn.execute(
                    "SELECT id, title, severity FROM findings WHERE case_id = ? AND id = ?",
                    (case_id, fid),
                ).fetchone()
                return dict(row) if row else None
            if ref.startswith("event:"):
                parts = ref.split(":")
                if len(parts) != 3:
                    return None
                evidence_id, line_no = parts[1], parts[2]
                try:
                    line = int(line_no)
                except ValueError:
                    return None
                row = conn.execute(
                    "SELECT id, evidence_id, line_no, user, action, target FROM events "
                    "WHERE case_id = ? AND evidence_id = ? AND line_no = ? LIMIT 1",
                    (case_id, evidence_id, line),
                ).fetchone()
                return dict(row) if row else None
            return None
        finally:
            conn.close()

    # ---------- mutations (ledger + index) ----------
    def record_note(
        self, case_id: str, actor: str, body: str, finding_id: str | None = None
    ) -> dict[str, Any]:
        body = (body or "").strip()
        if not body:
            raise ValidationError("La nota no puede estar vacía")
        if len(body) > 4000:
            raise ValidationError("La nota no puede superar 4000 caracteres")
        if finding_id:
            conn = self.connect()
            try:
                exists = conn.execute(
                    "SELECT 1 FROM findings WHERE case_id = ? AND id = ?", (case_id, finding_id)
                ).fetchone()
            finally:
                conn.close()
            if not exists:
                raise NotFoundError("Hallazgo no encontrado")
        entry = self.store.append_ledger(
            case_id, actor, "NOTE_ADDED", {"finding_id": finding_id, "body": body}
        )
        conn = self.connect()
        try:
            conn.execute(
                "INSERT OR REPLACE INTO notes(ledger_seq, case_id, finding_id, actor, ts, body) VALUES (?, ?, ?, ?, ?, ?)",
                (entry["seq"], case_id, finding_id, actor, entry["ts"], body),
            )
            conn.commit()
        finally:
            conn.close()
        return {"seq": entry["seq"], "ts": entry["ts"], "actor": actor, "body": body, "finding_id": finding_id}

    def set_triage(
        self, case_id: str, actor: str, finding_id: str, status: str
    ) -> dict[str, Any]:
        if status not in TRIAGE_STATUSES:
            raise ValidationError("Estado de triage inválido")
        finding = self.get_finding(case_id, finding_id)
        entry = self.store.append_ledger(
            case_id, actor, "TRIAGE_SET", {"finding_id": finding_id, "status": status}
        )
        conn = self.connect()
        try:
            conn.execute(
                "INSERT INTO finding_state(case_id, finding_id, status, updated_by, updated_at) "
                "VALUES (?, ?, ?, ?, ?) ON CONFLICT(case_id, finding_id) DO UPDATE SET "
                "status = excluded.status, updated_by = excluded.updated_by, updated_at = excluded.updated_at",
                (case_id, finding_id, status, actor, entry["ts"]),
            )
            conn.commit()
        finally:
            conn.close()
        return {
            "finding_id": finding["id"],
            "status": status,
            "label": TRIAGE_LABELS[status],
            "updated_by": actor,
            "updated_at": entry["ts"],
            "ledger_seq": entry["seq"],
        }

    def timeline(self, case_id: str, limit: int = 60) -> list[dict[str, Any]]:
        result = self.list_events(case_id, limit=limit, offset=0)
        events = result["events"]
        return sorted(
            events,
            key=lambda e: (e.get("ts_utc") or "", e["id"]),
            reverse=True,
        )
