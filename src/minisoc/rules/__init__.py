from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from ..errors import ValidationError
from ..util import parse_iso, sha256_text

SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}
SEVERITIES = tuple(SEVERITY_RANK)
RULE_TYPES = ("event", "sequence", "threshold")
DEFAULT_RULES_FILE = Path(__file__).parent / "pack.yaml"

REGEX_KEYS = ("target_re", "command_re", "raw_re", "user_re")
LIST_KEYS = ("sources", "actions", "users", "statuses", "actions_not")
BOOL_KEYS = ("parsed",)


@dataclass
class Rule:
    id: str
    version: int
    title: str
    severity: str
    type: str
    description: str
    explanation: str
    match: dict[str, Any] | None = None
    steps: list[dict[str, Any]] = field(default_factory=list)
    group_by: str | None = None
    window_seconds: int | None = None
    count: int | None = None
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass
class RuleSet:
    rules: list[Rule]
    hash: str
    path: str

    def version_summary(self) -> str:
        return ", ".join(f"{r.id}@v{r.version}" for r in self.rules)


def _compile_predicate(pred: dict[str, Any], context: str) -> dict[str, Any]:
    if not isinstance(pred, dict):
        raise ValidationError(f"{context}: la condición debe ser un objeto")
    compiled: dict[str, Any] = {}
    for key, value in pred.items():
        if key == "any_of":
            if not isinstance(value, list) or not value:
                raise ValidationError(f"{context}: any_of debe ser una lista no vacía")
            compiled[key] = [_compile_predicate(p, f"{context}.any_of[{i}]") for i, p in enumerate(value)]
        elif key == "none_of":
            if not isinstance(value, list) or not value:
                raise ValidationError(f"{context}: none_of debe ser una lista no vacía")
            compiled[key] = [_compile_predicate(p, f"{context}.none_of[{i}]") for i, p in enumerate(value)]
        elif key in REGEX_KEYS:
            try:
                compiled[key] = re.compile(str(value))
            except re.error as exc:
                raise ValidationError(f"{context}: regex inválida en {key}: {exc}") from exc
        elif key in LIST_KEYS:
            if not isinstance(value, list):
                raise ValidationError(f"{context}: {key} debe ser una lista")
            compiled[key] = [str(v) for v in value]
        elif key in BOOL_KEYS:
            compiled[key] = bool(value)
        elif key == "attrs_re":
            if not isinstance(value, dict):
                raise ValidationError(f"{context}: attrs_re debe ser un objeto")
            compiled[key] = {}
            for attr_key, pattern in value.items():
                try:
                    compiled[key][str(attr_key)] = re.compile(str(pattern))
                except re.error as exc:
                    raise ValidationError(f"{context}: regex inválida en attrs_re.{attr_key}: {exc}") from exc
        elif key == "attrs_in":
            if not isinstance(value, dict):
                raise ValidationError(f"{context}: attrs_in debe ser un objeto")
            compiled[key] = {str(k): [str(x) for x in v] for k, v in value.items()}
        else:
            raise ValidationError(f"{context}: clave de condición desconocida: {key}")
    return compiled


def load_rules(path: str | Path | None = None) -> RuleSet:
    rules_path = Path(path) if path else DEFAULT_RULES_FILE
    if not rules_path.is_file():
        raise ValidationError(f"No se encontró el archivo de reglas: {rules_path}")
    raw_bytes = rules_path.read_bytes()
    try:
        data = yaml.safe_load(raw_bytes.decode("utf-8")) or {}
    except yaml.YAMLError as exc:
        raise ValidationError(f"YAML de reglas inválido: {exc}") from exc
    entries = data.get("rules")
    if not isinstance(entries, list) or not entries:
        raise ValidationError("El archivo de reglas no contiene una lista 'rules'")
    rules: list[Rule] = []
    seen_ids: set[str] = set()
    for idx, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise ValidationError(f"Regla #{idx + 1}: debe ser un objeto")
        rule_id = str(entry.get("id") or "").strip()
        if not rule_id or not re.fullmatch(r"[a-z0-9][a-z0-9-]*", rule_id):
            raise ValidationError(f"Regla #{idx + 1}: id inválido")
        if rule_id in seen_ids:
            raise ValidationError(f"Regla duplicada: {rule_id}")
        seen_ids.add(rule_id)
        rule_type = str(entry.get("type") or "event")
        if rule_type not in RULE_TYPES:
            raise ValidationError(f"Regla {rule_id}: type debe ser {', '.join(RULE_TYPES)}")
        severity = str(entry.get("severity") or "").lower()
        if severity not in SEVERITIES:
            raise ValidationError(f"Regla {rule_id}: severity inválida")
        title = str(entry.get("title") or "").strip()
        explanation = str(entry.get("explanation") or "").strip()
        description = str(entry.get("description") or "").strip()
        if not title or not explanation:
            raise ValidationError(f"Regla {rule_id}: faltan title o explanation")
        version = int(entry.get("version") or 1)
        rule = Rule(
            id=rule_id,
            version=version,
            title=title,
            severity=severity,
            type=rule_type,
            description=description,
            explanation=explanation,
            raw=entry,
        )
        if rule_type == "event":
            if "match" not in entry:
                raise ValidationError(f"Regla {rule_id}: falta match")
            rule.match = _compile_predicate(entry["match"], f"{rule_id}.match")
        elif rule_type == "sequence":
            steps = entry.get("steps")
            if not isinstance(steps, list) or len(steps) < 2:
                raise ValidationError(f"Regla {rule_id}: sequence requiere al menos 2 pasos")
            compiled_steps = []
            for i, step in enumerate(steps):
                if not isinstance(step, dict):
                    raise ValidationError(f"Regla {rule_id}: paso {i + 1} inválido")
                compiled_steps.append(
                    {
                        "name": str(step.get("name") or f"paso {i + 1}"),
                        "match": _compile_predicate(step.get("match") or {}, f"{rule_id}.steps[{i}]"),
                    }
                )
            rule.steps = compiled_steps
            rule.group_by = str(entry.get("group_by") or "user")
            rule.window_seconds = int(entry.get("window_seconds") or 0) or None
            if not rule.window_seconds:
                raise ValidationError(f"Regla {rule_id}: sequence requiere window_seconds")
        else:  # threshold
            if "match" not in entry:
                raise ValidationError(f"Regla {rule_id}: falta match")
            rule.match = _compile_predicate(entry["match"], f"{rule_id}.match")
            rule.group_by = str(entry.get("group_by") or "user")
            rule.window_seconds = int(entry.get("window_seconds") or 0) or None
            rule.count = int(entry.get("count") or 0)
            if rule.count < 2:
                raise ValidationError(f"Regla {rule_id}: threshold requiere count >= 2")
        rules.append(rule)
    ruleset_hash = hashlib.sha256(raw_bytes).hexdigest()
    return RuleSet(rules=rules, hash=ruleset_hash, path=str(rules_path))


def _command_of(event: dict[str, Any]) -> str:
    attrs = event.get("attrs") or {}
    command = attrs.get("command")
    if command:
        return str(command)
    if event.get("action") == "sudo_command" and event.get("target"):
        return str(event.get("target"))
    return ""


def _attr_text(event: dict[str, Any], key: str) -> str:
    attrs = event.get("attrs") or {}
    value = attrs.get(key)
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False)
    return str(value)


def match_predicate(event: dict[str, Any], pred: dict[str, Any]) -> bool:
    if "any_of" in pred:
        if not any(match_predicate(event, p) for p in pred["any_of"]):
            return False
    if "none_of" in pred:
        if any(match_predicate(event, p) for p in pred["none_of"]):
            return False
    if "sources" in pred and event.get("source_kind") not in pred["sources"]:
        return False
    if "actions" in pred and event.get("action") not in pred["actions"]:
        return False
    if "actions_not" in pred and event.get("action") in pred["actions_not"]:
        return False
    if "users" in pred and event.get("user") not in pred["users"]:
        return False
    if "statuses" in pred and event.get("status") not in pred["statuses"]:
        return False
    if "parsed" in pred and bool(event.get("parsed")) != pred["parsed"]:
        return False
    if "target_re" in pred and not pred["target_re"].search(str(event.get("target") or "")):
        return False
    if "command_re" in pred and not pred["command_re"].search(_command_of(event)):
        return False
    if "raw_re" in pred and not pred["raw_re"].search(str(event.get("raw") or "")):
        return False
    if "user_re" in pred and not pred["user_re"].search(str(event.get("user") or "")):
        return False
    if "attrs_re" in pred:
        for key, regex in pred["attrs_re"].items():
            if not regex.search(_attr_text(event, key)):
                return False
    if "attrs_in" in pred:
        for key, values in pred["attrs_in"].items():
            if _attr_text(event, key) not in values:
                return False
    return True


def _group_value(event: dict[str, Any], group_by: str | None) -> str | None:
    if not group_by:
        return "all"
    if group_by.startswith("attrs."):
        value = (event.get("attrs") or {}).get(group_by.split(".", 1)[1])
    else:
        value = event.get(group_by)
    if value is None or value == "":
        return None
    return str(value)


def _dt(event: dict[str, Any]):
    ts = event.get("ts_utc")
    if not ts:
        return None
    try:
        return parse_iso(ts)
    except ValueError:
        return None


def _within_window(prev: dict[str, Any], nxt: dict[str, Any], seconds: int | None) -> bool:
    if not seconds:
        return True
    a, b = _dt(prev), _dt(nxt)
    if a is not None and b is not None:
        delta = (b - a).total_seconds()
        return 0 <= delta <= seconds
    # Sin timestamps: solo se permite dentro de la misma evidencia (orden de línea)
    return prev.get("evidence_id") == nxt.get("evidence_id")


def _finding_id(case_id: str, rule: Rule, events: list[dict[str, Any]]) -> str:
    """ID estable basado en referencias naturales, no en rowids de SQLite."""
    natural = sorted(
        f"{e.get('evidence_id')}:{e.get('line_no')}:{e.get('seq', 0)}" for e in events
    )
    key = f"{case_id}|{rule.id}|{rule.version}|" + ",".join(sorted(set(natural)))
    return "f-" + sha256_text(key)[:12]


def _make_finding(case_id: str, rule: Rule, events: list[dict[str, Any]]) -> dict[str, Any]:
    event_ids = sorted({int(e["id"]) for e in events})
    evidence_ids = sorted({str(e["evidence_id"]) for e in events})
    return {
        "id": _finding_id(case_id, rule, events),
        "case_id": case_id,
        "rule_id": rule.id,
        "rule_version": rule.version,
        "title": rule.title,
        "severity": rule.severity,
        "description": rule.description,
        "explanation": rule.explanation,
        "event_ids": event_ids,
        "evidence_ids": evidence_ids,
    }


def evaluate_rules(case_id: str, events: list[dict[str, Any]], rules: list[Rule]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for rule in rules:
        try:
            if rule.type == "event":
                assert rule.match is not None
                for event in events:
                    if event.get("parsed") and match_predicate(event, rule.match):
                        findings.append(_make_finding(case_id, rule, [event]))
            elif rule.type == "threshold":
                assert rule.match is not None
                matches = [
                    e for e in events if e.get("parsed") and match_predicate(e, rule.match)
                ]
                groups: dict[str, list[dict[str, Any]]] = {}
                for event in matches:
                    key = _group_value(event, rule.group_by)
                    if key is None:
                        continue
                    groups.setdefault(key, []).append(event)
                for _key, group_events in groups.items():
                    chosen = _first_threshold_window(group_events, rule.count or 2, rule.window_seconds)
                    if chosen:
                        findings.append(_make_finding(case_id, rule, chosen))
            elif rule.type == "sequence":
                groups = {}
                for event in events:
                    if not event.get("parsed"):
                        continue
                    key = _group_value(event, rule.group_by)
                    if key is None:
                        continue
                    groups.setdefault(key, []).append(event)
                for _key, group_events in groups.items():
                    for seq in _find_sequences(group_events, rule, limit=30):
                        findings.append(_make_finding(case_id, rule, seq))
        except Exception:  # noqa: BLE001
            # Una regla mal formada no debe tumbar el análisis; se omitirá esa regla.
            continue
    # Deduplicar por id (varias ventanas pueden converger)
    unique: dict[str, dict[str, Any]] = {}
    for finding in findings:
        unique.setdefault(finding["id"], finding)
    return sorted(
        unique.values(),
        key=lambda f: (SEVERITY_RANK.get(f["severity"], 9), f["rule_id"], f["id"]),
    )


def _first_threshold_window(
    group_events: list[dict[str, Any]], count: int, window: int | None
) -> list[dict[str, Any]] | None:
    if len(group_events) < count:
        return None
    dts = [_dt(e) for e in group_events]
    if window and all(dt is not None for dt in dts):
        start = 0
        for end in range(len(group_events)):
            while start <= end and (dts[end] - dts[start]).total_seconds() > window:  # type: ignore[operator]
                start += 1
            if end - start + 1 >= count:
                return group_events[start : end + 1]
        return None
    # Sin timestamps completos: ventana no evaluable; se agrupa por orden de ingesta
    return group_events[:count]


def _find_sequences(
    group_events: list[dict[str, Any]], rule: Rule, limit: int = 30
) -> list[list[dict[str, Any]]]:
    results: list[list[dict[str, Any]]] = []
    seen: set[tuple[int, ...]] = set()
    n = len(group_events)
    start = 0
    while start < n:
        if not match_predicate(group_events[start], rule.steps[0]["match"]):
            start += 1
            continue
        chain = [group_events[start]]
        cursor = start
        ok = True
        for step in rule.steps[1:]:
            found = None
            for idx in range(cursor + 1, n):
                candidate = group_events[idx]
                if not match_predicate(candidate, step["match"]):
                    continue
                if not _within_window(chain[-1], candidate, rule.window_seconds):
                    # Si ya pasó la ventana y hay timestamps, no seguir buscando
                    prev_dt, cand_dt = _dt(chain[-1]), _dt(candidate)
                    if prev_dt is not None and cand_dt is not None and cand_dt < prev_dt:
                        continue
                    if prev_dt is not None and cand_dt is not None:
                        if (cand_dt - prev_dt).total_seconds() > (rule.window_seconds or 0):
                            break
                    continue
                found = (idx, candidate)
                break
            if not found:
                ok = False
                break
            cursor, candidate = found
            chain.append(candidate)
        if ok:
            key = tuple(sorted(int(e["id"]) for e in chain))
            if key not in seen:
                seen.add(key)
                results.append(chain)
                if len(results) >= limit:
                    return results
            start = cursor + 1
        else:
            start += 1
    return results
