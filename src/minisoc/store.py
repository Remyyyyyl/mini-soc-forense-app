from __future__ import annotations

import fcntl
import json
import os
import re
import secrets
from pathlib import Path
from typing import Any, BinaryIO

from .config import Settings
from .errors import ConflictError, NotFoundError, ValidationError
from .util import (
    CASE_ID_RE,
    canonical_json,
    iso_utc,
    sha256_file,
    sha256_text,
    utcnow,
)

GENESIS_HASH = "0" * 64
SOURCE_KINDS = ("auth", "sudo", "audit", "journald", "syslog")


def detect_source_kind(filename: str) -> str:
    name = Path(filename).name.lower()
    if "auth.log" in name:
        return "auth"
    if "sudo.log" in name:
        return "sudo"
    if "audit.log" in name:
        return "audit"
    if name.endswith((".jsonl", ".json", ".ndjson")):
        return "journald"
    return "syslog"


class CaseStore:
    def __init__(self, settings: Settings):
        self.settings = settings
        settings.ensure_dirs()

    # ---------- paths ----------
    def case_dir(self, case_id: str) -> Path:
        if not CASE_ID_RE.match(case_id):
            raise ValidationError("Identificador de caso inválido")
        path = self.settings.cases_dir / case_id
        if not path.is_dir():
            raise NotFoundError(f"Caso no encontrado: {case_id}")
        return path

    def list_case_ids(self) -> list[str]:
        root = self.settings.cases_dir
        if not root.exists():
            return []
        ids = [p.name for p in root.iterdir() if p.is_dir() and CASE_ID_RE.match(p.name)]
        return sorted(ids)

    def ledger_path(self, case_id: str) -> Path:
        return self.case_dir(case_id) / "ledger.jsonl"

    def blobs_dir(self, case_id: str) -> Path:
        return self.case_dir(case_id) / "evidence" / "blobs"

    def ai_runs_path(self, case_id: str) -> Path:
        return self.case_dir(case_id) / "ai_runs.jsonl"

    # ---------- cases ----------
    def create_case(self, title: str, description: str = "", actor: str = "cli") -> dict[str, Any]:
        title = (title or "").strip()
        if not title:
            raise ValidationError("El caso necesita un título")
        if len(title) > 140:
            raise ValidationError("El título no puede superar 140 caracteres")
        description = (description or "").strip()
        if len(description) > 2000:
            raise ValidationError("La descripción no puede superar 2000 caracteres")
        for _ in range(10):
            case_id = "case-" + secrets.token_hex(4)
            path = self.settings.cases_dir / case_id
            if not path.exists():
                break
        else:
            raise ConflictError("No se pudo generar un identificador de caso único")
        path.mkdir(parents=True)
        (path / "evidence" / "blobs").mkdir(parents=True)
        (path / "exports").mkdir()
        created_at = iso_utc(utcnow())
        case = {
            "id": case_id,
            "title": title,
            "description": description,
            "created_at": created_at,
            "created_by": actor,
        }
        (path / "case.json").write_text(
            json.dumps(case, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        self.append_ledger(case_id, actor, "CASE_CREATED", case)
        return case

    def get_case(self, case_id: str) -> dict[str, Any]:
        path = self.case_dir(case_id) / "case.json"
        if not path.is_file():
            raise NotFoundError(f"Metadatos del caso no encontrados: {case_id}")
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise ValidationError(f"case.json corrupto en {case_id}: {exc}") from exc

    def list_cases(self) -> list[dict[str, Any]]:
        cases = []
        for case_id in self.list_case_ids():
            try:
                cases.append(self.get_case(case_id))
            except Exception:
                continue
        return sorted(cases, key=lambda c: c.get("created_at", ""), reverse=True)

    # ---------- ledger ----------
    def _read_ledger_lines(self, case_id: str) -> list[str]:
        path = self.ledger_path(case_id)
        if not path.is_file():
            return []
        return [line for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]

    def read_ledger(self, case_id: str) -> list[dict[str, Any]]:
        entries: list[dict[str, Any]] = []
        for idx, line in enumerate(self._read_ledger_lines(case_id), start=1):
            try:
                entry = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValidationError(f"ledger.jsonl corrupto en línea {idx}: {exc}") from exc
            if not isinstance(entry, dict):
                raise ValidationError(f"ledger.jsonl corrupto en línea {idx}: no es un objeto")
            entries.append(entry)
        return entries

    @staticmethod
    def entry_hash(entry_without_hash: dict[str, Any]) -> str:
        return sha256_text(canonical_json(entry_without_hash))

    def append_ledger(
        self, case_id: str, actor: str, action: str, payload: dict[str, Any]
    ) -> dict[str, Any]:
        case_dir = self.case_dir(case_id)
        ledger_path = case_dir / "ledger.jsonl"
        lock_path = case_dir / ".ledger.lock"
        with open(lock_path, "a+", encoding="utf-8") as lock:
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
            try:
                entries = self.read_ledger(case_id)
                if entries:
                    last = entries[-1]
                    seq = int(last.get("seq", len(entries))) + 1
                    prev_hash = str(last.get("hash", ""))
                else:
                    seq = 1
                    prev_hash = GENESIS_HASH
                entry = {
                    "seq": seq,
                    "ts": iso_utc(utcnow()),
                    "actor": actor or "system",
                    "action": action,
                    "payload": payload,
                    "prev_hash": prev_hash,
                }
                entry["hash"] = self.entry_hash(entry)
                with open(ledger_path, "a", encoding="utf-8") as fh:
                    fh.write(canonical_json(entry) + "\n")
                    fh.flush()
                    os.fsync(fh.fileno())
                return entry
            finally:
                fcntl.flock(lock.fileno(), fcntl.LOCK_UN)

    def evidence_from_ledger(self, case_id: str) -> list[dict[str, Any]]:
        result: list[dict[str, Any]] = []
        try:
            entries = self.read_ledger(case_id)
        except ValidationError:
            return result
        for entry in entries:
            if entry.get("action") == "EVIDENCE_INGESTED":
                payload = dict(entry.get("payload") or {})
                payload.setdefault("acquired_at", entry.get("ts"))
                payload["ledger_seq"] = entry.get("seq")
                result.append(payload)
        return result

    # ---------- evidence ----------
    def ingest_evidence(
        self,
        case_id: str,
        filename: str,
        stream: BinaryIO,
        source_kind: str | None = None,
        notes: str = "",
        actor: str = "cli",
        source_path: str | None = None,
    ) -> dict[str, Any]:
        self.case_dir(case_id)
        safe_name = Path(filename or "evidence.log").name.strip() or "evidence.log"
        if len(safe_name) > 255:
            raise ValidationError("El nombre del archivo es demasiado largo")
        kind = (source_kind or detect_source_kind(safe_name)).lower()
        if kind == "auto":
            kind = detect_source_kind(safe_name)
        if kind not in SOURCE_KINDS:
            raise ValidationError(
                f"Tipo de fuente no soportado: {kind}. Usa: {', '.join(SOURCE_KINDS)}"
            )
        notes = (notes or "").strip()[:2000] or ""
        blobs = self.blobs_dir(case_id)
        blobs.mkdir(parents=True, exist_ok=True)
        tmp_path = blobs / f".incoming-{secrets.token_hex(8)}"
        digest = __import__("hashlib").sha256()
        size = 0
        try:
            with open(tmp_path, "wb") as out:
                while True:
                    chunk = stream.read(1 << 16)
                    if not chunk:
                        break
                    digest.update(chunk)
                    size += len(chunk)
                    out.write(chunk)
                out.flush()
                os.fsync(out.fileno())
            sha = digest.hexdigest()
            existing = next(
                (e for e in self.evidence_from_ledger(case_id) if e.get("sha256") == sha), None
            )
            if existing:
                tmp_path.unlink(missing_ok=True)
                existing = dict(existing)
                existing["duplicate"] = True
                return existing
            blob_path = blobs / sha
            if not blob_path.exists():
                os.replace(tmp_path, blob_path)
                try:
                    os.chmod(blob_path, 0o444)
                except OSError:
                    pass
            else:
                # Nunca sobrescribir un blob existente; comprobar que coincide.
                if sha256_file(blob_path) != sha:
                    raise ConflictError("El blob existente no coincide con su hash")
                tmp_path.unlink(missing_ok=True)
            evidence_id = "ev-" + sha[:12]
            if any(e.get("evidence_id") == evidence_id for e in self.evidence_from_ledger(case_id)):
                raise ConflictError("Colisión de identificador de evidencia")
            payload = {
                "evidence_id": evidence_id,
                "sha256": sha,
                "size": size,
                "filename": safe_name,
                "source_kind": kind,
                "notes": notes,
                "source_path": source_path,
                "acquired_at": iso_utc(utcnow()),
            }
            self.append_ledger(case_id, actor, "EVIDENCE_INGESTED", payload)
            payload["duplicate"] = False
            return payload
        finally:
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)

    # ---------- ai runs ----------
    def append_ai_run(self, case_id: str, record: dict[str, Any]) -> None:
        path = self.ai_runs_path(case_id)
        with open(path, "a", encoding="utf-8") as fh:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            try:
                fh.write(canonical_json(record) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            finally:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)

    def read_ai_runs(self, case_id: str, limit: int = 40) -> list[dict[str, Any]]:
        path = self.ai_runs_path(case_id)
        if not path.is_file():
            return []
        runs = []
        for line in path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            try:
                runs.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return list(reversed(runs))[:limit]

    # ---------- verification ----------
    def verify_case(
        self, case_id: str, record: bool = False, actor: str = "system"
    ) -> dict[str, Any]:
        case_dir = self.case_dir(case_id)
        errors: list[str] = []
        warnings: list[str] = []
        ledger_info: dict[str, Any] = {
            "entries": 0,
            "head_hash": None,
            "valid": False,
        }
        entries: list[dict[str, Any]] = []
        try:
            lines = self._read_ledger_lines(case_id)
            if not lines:
                errors.append("El ledger está vacío")
            prev = GENESIS_HASH
            for idx, line in enumerate(lines, start=1):
                try:
                    entry = json.loads(line)
                except json.JSONDecodeError as exc:
                    errors.append(f"Ledger línea {idx}: JSON inválido ({exc})")
                    break
                if not isinstance(entry, dict):
                    errors.append(f"Ledger línea {idx}: no es un objeto")
                    break
                if entry.get("seq") != idx:
                    errors.append(f"Ledger línea {idx}: secuencia {entry.get('seq')} != {idx}")
                if entry.get("prev_hash") != prev:
                    errors.append(f"Ledger línea {idx}: prev_hash no coincide")
                claimed = entry.get("hash")
                body = {k: v for k, v in entry.items() if k != "hash"}
                if claimed != self.entry_hash(body):
                    errors.append(f"Ledger línea {idx}: hash recalculado no coincide")
                prev = str(claimed or "")
                entries.append(entry)
            if entries:
                ledger_info["entries"] = len(entries)
                ledger_info["head_hash"] = entries[-1].get("hash")
            ledger_info["valid"] = not errors
        except Exception as exc:  # noqa: BLE001
            errors.append(f"No se pudo leer el ledger: {exc}")

        # Metadatos del caso
        case_meta_ok = False
        case_meta = None
        try:
            case_meta = json.loads((case_dir / "case.json").read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001
            errors.append(f"case.json ilegible: {exc}")
        if entries and case_meta is not None:
            created = next((e for e in entries if e.get("action") == "CASE_CREATED"), None)
            if not created:
                errors.append("El ledger no contiene CASE_CREATED")
            else:
                expected = created.get("payload") or {}
                fields = ("id", "title", "description", "created_at", "created_by")
                mismatched = [f for f in fields if case_meta.get(f) != expected.get(f)]
                if mismatched:
                    errors.append(
                        "case.json no coincide con CASE_CREATED: " + ", ".join(mismatched)
                    )
                else:
                    case_meta_ok = True
        elif case_meta is not None and not entries:
            errors.append("No se puede validar case.json sin ledger")

        # Evidencia
        evidence_items: list[dict[str, Any]] = []
        referenced: set[str] = set()
        seen_ids: set[str] = set()
        for entry in entries:
            if entry.get("action") != "EVIDENCE_INGESTED":
                continue
            payload = entry.get("payload") or {}
            sha = payload.get("sha256")
            evidence_id = payload.get("evidence_id")
            item: dict[str, Any] = {
                "evidence_id": evidence_id,
                "filename": payload.get("filename"),
                "sha256": sha,
                "size": payload.get("size"),
                "exists": False,
                "hash_ok": False,
                "size_ok": False,
                "ok": False,
            }
            if evidence_id in seen_ids:
                errors.append(f"Evidencia duplicada en ledger: {evidence_id}")
            seen_ids.add(evidence_id)
            if not sha or not re.fullmatch(r"[a-f0-9]{64}", str(sha)):
                errors.append(f"Evidencia {evidence_id}: sha256 inválido en ledger")
                evidence_items.append(item)
                continue
            referenced.add(sha)
            blob = self.blobs_dir(case_id) / sha
            item["exists"] = blob.is_file()
            if item["exists"]:
                actual_sha = sha256_file(blob)
                actual_size = blob.stat().st_size
                item["actual_sha256"] = actual_sha
                item["hash_ok"] = actual_sha == sha
                item["size_ok"] = actual_size == payload.get("size")
                item["ok"] = item["hash_ok"] and item["size_ok"]
                if not item["hash_ok"]:
                    errors.append(f"Evidencia {evidence_id}: hash del blob no coincide")
                if not item["size_ok"]:
                    errors.append(f"Evidencia {evidence_id}: tamaño del blob no coincide")
            else:
                errors.append(f"Evidencia {evidence_id}: falta el blob {sha}")
            evidence_items.append(item)

        blobs_dir = self.blobs_dir(case_id)
        if blobs_dir.is_dir():
            for child in sorted(blobs_dir.iterdir()):
                if child.name.startswith("."):
                    continue
                if child.name not in referenced:
                    warnings.append(f"Blob no referenciado en el ledger: {child.name}")

        result = {
            "case_id": case_id,
            "ok": not errors,
            "verified_at": iso_utc(utcnow()),
            "errors": errors,
            "warnings": warnings,
            "ledger": ledger_info,
            "case_meta_ok": case_meta_ok,
            "evidence": evidence_items,
        }
        if record and ledger_info["valid"]:
            entry = self.append_ledger(
                case_id,
                actor,
                "VERIFY_RUN",
                {
                    "ok": result["ok"],
                    "errors": len(errors),
                    "warnings": len(warnings),
                    "evidence_checked": len(evidence_items),
                },
            )
            result["recorded_seq"] = entry["seq"]
        return result

    def sha256_evidence(self, case_id: str, sha: str) -> str:
        blob = self.blobs_dir(case_id) / sha
        if not blob.is_file():
            raise NotFoundError("Blob de evidencia no encontrado")
        return sha256_file(blob)
