from __future__ import annotations

from pathlib import Path

import pytest

from minisoc.auth import AuthDB
from minisoc.config import Settings
from minisoc.index import IndexDB
from minisoc.store import CaseStore

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "logs"


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    s = Settings(
        data_dir=tmp_path / "data",
        secret_key="test-secret-key-not-for-production",
        ai_model="fake-model",
        ai_enabled=False,
    )
    s.ensure_dirs()
    return s


@pytest.fixture
def store(settings: Settings) -> CaseStore:
    return CaseStore(settings)


@pytest.fixture
def index(settings: Settings, store: CaseStore) -> IndexDB:
    return IndexDB(settings, store)


@pytest.fixture
def auth(settings: Settings) -> AuthDB:
    return AuthDB(settings)


@pytest.fixture
def demo_case(settings: Settings, store: CaseStore, index: IndexDB) -> dict:
    case = store.create_case("Incidente web01", "Caso sintético de prueba", actor="tester")
    evidence_ids = []
    for name in ("auth.log", "sudo.log", "audit.log", "journald.jsonl", "syslog.log"):
        with open(FIXTURES / name, "rb") as fh:
            result = store.ingest_evidence(
                case["id"], name, fh, source_kind=None, notes="fixture", actor="tester"
            )
        evidence_ids.append(result["evidence_id"])
    index.sync_case(case["id"])
    return {"case": case, "evidence_ids": evidence_ids}
