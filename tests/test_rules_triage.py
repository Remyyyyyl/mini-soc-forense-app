from __future__ import annotations

from minisoc.index import IndexDB
from minisoc.rules import load_rules
from minisoc.store import CaseStore


def test_rules_pack_loads_and_versions():
    ruleset = load_rules()
    ids = {r.id for r in ruleset.rules}
    assert {
        "credential-access",
        "sensitive-data-access",
        "archive-staging",
        "network-exfil-tool",
        "exfil-chain",
        "ssh-bruteforce",
        "ssh-success-after-failures",
        "destructive-command",
        "mass-deletion",
        "permission-weakening",
    } <= ids
    assert len(ruleset.hash) == 64
    assert all(r.version >= 1 for r in ruleset.rules)


def test_demo_case_findings(demo_case, index: IndexDB):
    cid = demo_case["case"]["id"]
    findings = index.list_findings(cid)
    by_rule: dict[str, list] = {}
    for f in findings:
        by_rule.setdefault(f["rule_id"], []).append(f)

    # La cadena de alice en sudo.log y la de uid:1000 en audit.log
    assert len(by_rule["exfil-chain"]) == 2
    assert all(f["severity"] == "critical" for f in by_rule["exfil-chain"])
    # Falso positivo: la regla de acceso a credenciales salta con /etc/shadow de bob
    assert "credential-access" in by_rule
    assert any("bob" in json_users(index, cid, f) for f in by_rule["credential-access"])
    # Fuerza bruta y éxito posterior (una secuencia por grupo)
    assert len(by_rule["ssh-bruteforce"]) == 1
    assert len(by_rule["ssh-success-after-failures"]) == 1
    # Borrado masivo por umbral
    assert len(by_rule["mass-deletion"]) == 1
    assert len(by_rule["permission-weakening"]) == 1
    assert len(by_rule["destructive-command"]) == 1
    # Todos los hallazgos tienen eventos y explicación
    for f in findings:
        assert f["event_ids"]
        assert f["explanation"]
        assert f["id"].startswith("f-")


def json_users(index: IndexDB, case_id: str, finding: dict) -> str:
    users = []
    for event_id in finding["event_ids"]:
        users.append(str(index.get_event(case_id, event_id).get("user")))
    return ",".join(users)


def test_exfil_chain_event_details(demo_case, index: IndexDB):
    cid = demo_case["case"]["id"]
    chains = [f for f in index.list_findings(cid) if f["rule_id"] == "exfil-chain"]
    alice_chain = next(
        f for f in chains if any(index.get_event(cid, eid).get("user") == "alice" for eid in f["event_ids"])
    )
    events = [index.get_event(cid, eid) for eid in alice_chain["event_ids"]]
    assert [e["user"] for e in events] == ["alice", "alice", "alice"]
    assert "passwd" in events[0]["target"]
    assert "tar" in events[1]["target"]
    assert "scp" in events[2]["target"]
    detail = index.get_finding(cid, alice_chain["id"])
    assert len(detail["events"]) == 3


def test_finding_ids_are_stable_across_reindex(demo_case, index: IndexDB):
    cid = demo_case["case"]["id"]
    before = sorted(f["id"] for f in index.list_findings(cid))
    index.sync_case(cid)
    after = sorted(f["id"] for f in index.list_findings(cid))
    assert before == after


def test_triage_and_notes_persist_across_reindex(demo_case, index: IndexDB, store: CaseStore):
    cid = demo_case["case"]["id"]
    finding = index.list_findings(cid)[0]
    result = index.set_triage(cid, "analyst1", finding["id"], "confirmed")
    assert result["label"] == "Confirmado"
    note = index.record_note(
        cid, "analyst1", "Verificado con el equipo de infraestructura", finding_id=finding["id"]
    )
    assert note["seq"] >= 1
    index.record_note(cid, "analyst1", "Nota general del caso")
    assert store.read_ledger(cid)[-1]["action"] == "NOTE_ADDED"

    index.sync_case(cid)
    detail = index.get_finding(cid, finding["id"])
    assert detail["status"] == "confirmed"
    assert detail["updated_by"] == "analyst1"
    assert len(detail["notes"]) == 1
    assert detail["notes"][0]["body"].startswith("Verificado")
    general = index.list_notes(cid)
    assert any(n["finding_id"] is None and "Nota general" in n["body"] for n in general)

    index.set_triage(cid, "analyst1", finding["id"], "false_positive")
    index.sync_case(cid)
    assert index.get_finding(cid, finding["id"])["status"] == "false_positive"


def test_timeline_and_search(demo_case, index: IndexDB):
    cid = demo_case["case"]["id"]
    result = index.list_events(cid, q="handoff")
    assert result["total"] >= 1
    assert any("handoff" in e["raw"] for e in result["events"])
    result = index.list_events(cid, user="bob", source="sudo")
    assert result["total"] == 2
    assert all(e["user"] == "bob" for e in result["events"])
    timeline = index.timeline(cid, limit=10)
    assert len(timeline) == 10
    finding = index.list_findings(cid)[0]
    scoped = index.list_events(cid, finding_id=finding["id"])
    assert scoped["total"] == len(finding["event_ids"])
