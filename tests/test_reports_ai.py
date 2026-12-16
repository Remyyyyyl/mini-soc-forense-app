from __future__ import annotations

import json

import pytest

from minisoc.ai import (
    AIServiceError,
    OpenAICompatibleProvider,
    build_context,
    extract_json,
    run_ai_task,
    validate_ai_output,
)
from minisoc.config import load_settings
from minisoc.errors import AIServiceError as ServiceError
from minisoc.index import IndexDB
from minisoc.reports import build_report_core, export_report, report_digest, to_html
from minisoc.store import CaseStore


def test_export_reports_all_formats(demo_case, index: IndexDB, store: CaseStore, settings):
    cid = demo_case["case"]["id"]
    # Nota con HTML para comprobar escape
    index.record_note(cid, "tester", "<script>alert('x')</script>")
    core = build_report_core(settings, index, store, cid, generated_by="tester")
    assert core["case"]["id"] == cid
    assert core["summary"]["finding_count"] == len(core["findings"])
    assert core["verification"]["ok"] is True
    assert len(report_digest(core)) == 64

    html = to_html(core)
    assert "<script>alert" not in html
    assert "&lt;script&gt;" in html

    exported = {}
    for fmt in ("json", "md", "html"):
        result = export_report(settings, index, store, cid, fmt, "tester")
        exported[fmt] = result
        assert len(result["sha256"]) == 64
        assert result["ledger_seq"] > 0
        assert result["filename"].endswith(f".{fmt}")
        with open(result["path"], encoding="utf-8") as fh:
            assert fh.read() == result["content"]
    data = json.loads(exported["json"]["content"])
    assert data["report_sha256"] == report_digest(core)
    assert data["case"]["id"] == cid
    assert "exfil-chain" in {f["rule_id"] for f in data["findings"]}
    assert "# Informe forense" in exported["md"]["content"]
    assert "<!DOCTYPE html>" in exported["html"]["content"]
    ledger_tail = store.read_ledger(cid)[-3:]
    assert [e["action"] for e in ledger_tail] == ["REPORT_EXPORTED"] * 3
    assert ledger_tail[0]["payload"]["sha256"] == exported["json"]["sha256"]


class FakeProvider:
    def __init__(self, response: str | dict, model: str = "fake-model"):
        self.response = response
        self.model = model
        self.base_url = "http://fake"
        self.calls = []

    def chat(self, messages, temperature=0.1, max_tokens=900):
        self.calls.append(messages)
        if isinstance(self.response, Exception):
            raise self.response
        if isinstance(self.response, dict):
            return json.dumps(self.response)
        return self.response


def _refs(index: IndexDB, cid: str):
    finding = index.list_findings(cid)[0]
    event = index.list_events(cid, limit=1)["events"][0]
    return f"finding:{finding['id']}", f"event:{event['evidence_id']}:{event['line_no']}"


def test_build_context_and_extract_json(demo_case, index: IndexDB):
    cid = demo_case["case"]["id"]
    bundle = build_context(index, cid)
    assert bundle["counts"]["events"] > 0
    assert bundle["counts"]["findings"] > 0
    assert "case_data" not in json.dumps(bundle["context"])
    assert extract_json('```json\n{"a": 1}\n```') == {"a": 1}
    assert extract_json('texto previo {"a": 2} texto') == {"a": 2}
    with pytest.raises(ServiceError):
        extract_json("sin json")


def test_ai_summary_validates_citations(demo_case, index: IndexDB, store: CaseStore, settings):
    cid = demo_case["case"]["id"]
    good_finding, good_event = _refs(index, cid)
    provider = FakeProvider(
        {
            "summary": "Hay una posible cadena de exfiltración.",
            "highlights": [
                {"claim": "Se accedió a datos sensibles", "citations": [good_finding, "finding:f-invalida"]},
                {"claim": "Afirmación sin respaldo", "citations": ["event:ev-000000000000:999"]},
            ],
            "uncertainties": ["Revisar destino de red"],
        }
    )
    record = run_ai_task(settings, index, store, cid, "summary", "tester", provider=provider)
    assert record["ok"] is True
    result = record["result"]
    assert result["summary"].startswith("Hay")
    first, second = result["highlights"]
    assert first["citations"] == [good_finding]
    assert first["invalid_citations"] == ["finding:f-invalida"]
    assert first["unbacked"] is False
    assert second["unbacked"] is True
    assert second["invalid_citations"] == ["event:ev-000000000000:999"]
    # El prompt incluye advertencia de datos no confiables y la cita del contexto
    system = provider.calls[0][0]["content"]
    assert "DATOS NO CONFIABLES" in system
    assert good_event in provider.calls[0][1]["content"]
    # Procedencia registrada
    runs = store.read_ai_runs(cid)
    assert runs[0]["id"] == record["id"]
    assert runs[0]["prompt_version"] == "1"
    assert runs[0]["context_hash"] == record["context_hash"]
    entries = store.read_ledger(cid)
    assert entries[-1]["action"] == "AI_RUN"
    assert entries[-1]["payload"]["run_id"] == record["id"]


def test_ai_ask_and_next_steps(demo_case, index: IndexDB, store: CaseStore, settings):
    cid = demo_case["case"]["id"]
    good_finding, good_event = _refs(index, cid)
    ask_provider = FakeProvider(
        {
            "answer": "El usuario alice ejecutó tar y scp.",
            "citations": [good_finding, good_event],
            "insufficient_evidence": False,
            "follow_up": ["Revisar 198.51.100.20"],
        }
    )
    record = run_ai_task(
        settings, index, store, cid, "ask", "tester", question="¿Qué hizo alice?", provider=ask_provider
    )
    assert record["result"]["citations"] == [good_finding, good_event]
    assert record["question"] == "¿Qué hizo alice?"
    assert "Pregunta del analista" in ask_provider.calls[0][1]["content"]

    next_provider = FakeProvider(
        {
            "steps": [
                {"action": "Revisar conexiones salientes", "rationale": "Hay scp", "citations": [good_event, "finding:falsa"]}
            ]
        }
    )
    record = run_ai_task(settings, index, store, cid, "next_steps", "tester", provider=next_provider)
    step = record["result"]["steps"][0]
    assert step["citations"] == [good_event]
    assert step["invalid_citations"] == ["finding:falsa"]
    assert record["invalid_citations"] == ["finding:falsa"]


def test_ai_errors_are_recorded(demo_case, index: IndexDB, store: CaseStore, settings):
    cid = demo_case["case"]["id"]
    provider = FakeProvider(ServiceError("modelo caído"))
    with pytest.raises(AIServiceError):
        run_ai_task(settings, index, store, cid, "summary", "tester", provider=provider)
    runs = store.read_ai_runs(cid)
    assert runs[0]["ok"] is False
    assert "modelo caído" in runs[0]["error"]
    ledger = store.read_ledger(cid)
    assert ledger[-1]["action"] == "AI_RUN"
    assert ledger[-1]["payload"]["ok"] is False

    bad_json = FakeProvider("no es json")
    with pytest.raises(AIServiceError):
        run_ai_task(settings, index, store, cid, "summary", "tester", provider=bad_json)

    with pytest.raises(AIServiceError):
        run_ai_task(settings, index, store, cid, "ask", "tester", question="  ", provider=bad_json)


def test_provider_sends_optional_api_key(monkeypatch):
    captured: dict = {}

    class FakeResponse:
        status_code = 200
        text = ""

        def json(self):
            return {"choices": [{"message": {"content": "{}"}}]}

    def fake_post(url, json=None, headers=None, timeout=None):
        captured.update(url=url, body=json, headers=headers)
        return FakeResponse()

    monkeypatch.setattr("minisoc.ai.httpx.post", fake_post)
    provider = OpenAICompatibleProvider(
        "http://127.0.0.1:9999/", "test-model", api_key="secret-token"
    )
    assert provider.chat([{"role": "user", "content": "hola"}]) == "{}"
    assert captured["url"] == "http://127.0.0.1:9999/v1/chat/completions"
    assert captured["headers"]["Authorization"] == "Bearer secret-token"
    assert captured["body"]["model"] == "test-model"

    without_key = OpenAICompatibleProvider("http://127.0.0.1:9999", "test-model")
    captured.clear()
    without_key.chat([{"role": "user", "content": "hola"}])
    assert "Authorization" not in captured["headers"]


def test_settings_reads_optional_api_key(monkeypatch, tmp_path):
    monkeypatch.setenv("MINISOC_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.delenv("MINISOC_AI_API_KEY", raising=False)
    assert load_settings().ai_api_key is None
    monkeypatch.setenv("MINISOC_AI_API_KEY", "token-123")
    assert load_settings().ai_api_key == "token-123"


def test_validate_ai_output_rejects_empty(demo_case, index: IndexDB):
    cid = demo_case["case"]["id"]
    with pytest.raises(ServiceError):
        validate_ai_output("summary", {"summary": "x"}, index, cid)
    with pytest.raises(ServiceError):
        validate_ai_output("next_steps", {"steps": "no"}, index, cid)
    with pytest.raises(ServiceError):
        validate_ai_output("ask", {"answer": ""}, index, cid)
