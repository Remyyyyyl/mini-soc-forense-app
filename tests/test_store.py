from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from minisoc.errors import NotFoundError, ValidationError
from minisoc.store import GENESIS_HASH, CaseStore, detect_source_kind


def test_detect_source_kind():
    assert detect_source_kind("auth.log") == "auth"
    assert detect_source_kind("/tmp/audit.log") == "audit"
    assert detect_source_kind("sudo.log") == "sudo"
    assert detect_source_kind("journal.jsonl") == "journald"
    assert detect_source_kind("messages") == "syslog"


def test_create_case_and_ledger_genesis(store: CaseStore):
    case = store.create_case("  Caso uno  ", "desc", actor="alice")
    assert case["title"] == "Caso uno"
    assert case["id"].startswith("case-")
    assert store.get_case(case["id"])["created_by"] == "alice"
    entries = store.read_ledger(case["id"])
    assert len(entries) == 1
    entry = entries[0]
    assert entry["action"] == "CASE_CREATED"
    assert entry["seq"] == 1
    assert entry["prev_hash"] == GENESIS_HASH
    assert entry["hash"] == store.entry_hash({k: v for k, v in entry.items() if k != "hash"})
    with pytest.raises(ValidationError):
        store.create_case("   ")
    with pytest.raises(NotFoundError):
        store.get_case("case-00000000")
    with pytest.raises(ValidationError):
        store.case_dir("../etc")


def test_ingest_dedup_and_verify(store: CaseStore, tmp_path: Path):
    case = store.create_case("Caso ingesta")
    cid = case["id"]
    content = b"Dec  1 10:00:00 host sshd[1]: Accepted password for root from 1.2.3.4 port 22 ssh2\n"
    first = store.ingest_evidence(cid, "auth.log", __import__("io").BytesIO(content), actor="bob")
    assert first["duplicate"] is False
    assert first["size"] == len(content)
    assert first["source_kind"] == "auth"
    blob = store.blobs_dir(cid) / first["sha256"]
    assert blob.is_file()
    assert oct(blob.stat().st_mode & 0o777) == "0o444"

    second = store.ingest_evidence(cid, "otro-nombre.log", __import__("io").BytesIO(content))
    assert second["duplicate"] is True
    assert second["evidence_id"] == first["evidence_id"]
    assert len(store.read_ledger(cid)) == 2

    result = store.verify_case(cid)
    assert result["ok"] is True
    assert result["ledger"]["valid"] is True
    assert result["ledger"]["entries"] == 2
    assert result["evidence"][0]["ok"] is True
    assert result["case_meta_ok"] is True

    recorded = store.verify_case(cid, record=True, actor="bob")
    assert recorded["ok"] is True
    assert recorded["recorded_seq"] == 3
    assert store.read_ledger(cid)[-1]["action"] == "VERIFY_RUN"


def test_verify_detects_tampered_blob(store: CaseStore):
    case = store.create_case("Caso manipulado")
    cid = case["id"]
    data = b"Dec  1 10:00:00 host sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2\n"
    ev = store.ingest_evidence(cid, "auth.log", __import__("io").BytesIO(data))
    blob = store.blobs_dir(cid) / ev["sha256"]
    os.chmod(blob, 0o644)
    blob.write_bytes(data[:-2])
    result = store.verify_case(cid)
    assert result["ok"] is False
    assert any("hash del blob no coincide" in e for e in result["errors"])
    assert any("tamaño del blob no coincide" in e for e in result["errors"])


def test_verify_detects_tampered_ledger_and_case_json(store: CaseStore):
    case = store.create_case("Caso ledger")
    cid = case["id"]
    store.ingest_evidence(
        cid, "auth.log", __import__("io").BytesIO(b"line\n"), source_kind="auth"
    )
    ledger_path = store.ledger_path(cid)
    original = ledger_path.read_text(encoding="utf-8")
    lines = original.splitlines()
    entry = json.loads(lines[1])
    entry["payload"]["notes"] = "alterado"
    lines[1] = json.dumps(entry)
    ledger_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    result = store.verify_case(cid)
    assert result["ok"] is False
    assert any("hash recalculado no coincide" in e for e in result["errors"])

    # Restaurar ledger y alterar case.json
    ledger_path.write_text(original, encoding="utf-8")
    case_file = store.case_dir(cid) / "case.json"
    meta = json.loads(case_file.read_text(encoding="utf-8"))
    meta["title"] = "Título cambiado"
    case_file.write_text(json.dumps(meta), encoding="utf-8")
    result = store.verify_case(cid)
    assert result["ok"] is False
    assert result["case_meta_ok"] is False
    assert any("case.json no coincide" in e for e in result["errors"])


def test_verify_detects_missing_blob_and_orphan_warning(store: CaseStore):
    case = store.create_case("Caso falta")
    cid = case["id"]
    ev = store.ingest_evidence(
        cid, "auth.log", __import__("io").BytesIO(b"line\n"), source_kind="auth"
    )
    orphan = store.blobs_dir(cid) / ("a" * 64)
    orphan.write_bytes(b"x")
    (store.blobs_dir(cid) / ev["sha256"]).unlink()
    result = store.verify_case(cid)
    assert result["ok"] is False
    assert any("falta el blob" in e for e in result["errors"])
    assert any("Blob no referenciado" in w for w in result["warnings"])


def test_ingest_validation(store: CaseStore):
    case = store.create_case("Caso validación")
    with pytest.raises(ValidationError):
        store.ingest_evidence(
            case["id"], "x.log", __import__("io").BytesIO(b"x"), source_kind="inventado"
        )
    result = store.ingest_evidence(
        case["id"], "../../etc/passwd", __import__("io").BytesIO(b"x"), source_kind="syslog"
    )
    assert result["filename"] == "passwd"
    with pytest.raises(NotFoundError):
        store.append_ledger("case-ffffffff", "x", "X", {})
