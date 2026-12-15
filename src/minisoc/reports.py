from __future__ import annotations

import html
import json
from datetime import datetime
from typing import Any

from .config import Settings
from .errors import ValidationError
from .index import TRIAGE_LABELS, IndexDB
from .store import CaseStore
from .util import canonical_json, iso_utc, sha256_text, utcnow

SEVERITY_LABELS = {
    "critical": "Crítico",
    "high": "Alto",
    "medium": "Medio",
    "low": "Bajo",
}


def _event_summary(event: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": event["id"],
        "evidence_id": event["evidence_id"],
        "line_no": event["line_no"],
        "ts_utc": event.get("ts_utc"),
        "host": event.get("host"),
        "user": event.get("user"),
        "action": event.get("action"),
        "target": event.get("target"),
        "status": event.get("status"),
        "source_kind": event.get("source_kind"),
        "raw": event.get("raw"),
        "line_refs": event.get("line_refs", []),
        "parsed": event.get("parsed"),
    }


def build_report_core(
    settings: Settings, index: IndexDB, store: CaseStore, case_id: str, generated_by: str = "system"
) -> dict[str, Any]:
    case = store.get_case(case_id)
    verification = store.verify_case(case_id, record=False)
    evidence = index.list_evidence(case_id)
    findings_summary = index.list_findings(case_id)
    findings = []
    for summary in findings_summary:
        full = index.get_finding(case_id, summary["id"])
        findings.append(
            {
                "id": full["id"],
                "rule_id": full["rule_id"],
                "rule_version": full["rule_version"],
                "title": full["title"],
                "severity": full["severity"],
                "severity_label": SEVERITY_LABELS.get(full["severity"], full["severity"]),
                "description": full.get("description"),
                "explanation": full.get("explanation"),
                "status": full.get("status"),
                "status_label": TRIAGE_LABELS.get(full.get("status"), full.get("status")),
                "updated_by": full.get("updated_by"),
                "updated_at": full.get("updated_at"),
                "first_ts": full.get("first_ts"),
                "evidence_ids": full["evidence_ids"],
                "notes": [
                    {"actor": n["actor"], "ts": n["ts"], "body": n["body"]}
                    for n in full.get("notes", [])
                ],
                "events": [_event_summary(e) for e in full.get("events", [])],
            }
        )
    events_result = index.list_events(case_id, limit=100000, offset=0)
    events = [_event_summary(e) for e in events_result["events"]]
    stats = index.case_stats(case_id)
    core = {
        "schema_version": "1.0",
        "generated_at": iso_utc(utcnow()),
        "generated_by": generated_by,
        "case": case,
        "summary": {
            "evidence_count": stats["evidence_count"],
            "event_count": stats["event_count"],
            "unparsed_count": stats["unparsed_count"],
            "finding_count": stats["finding_count"],
            "severity_counts": stats["severity_counts"],
            "triage_counts": stats["triage_counts"],
        },
        "verification": verification,
        "evidence": evidence,
        "findings": findings,
        "notes": index.list_notes(case_id),
        "events": events,
    }
    return core


def report_digest(core: dict[str, Any]) -> str:
    return sha256_text(canonical_json(core))


def to_json(core: dict[str, Any]) -> str:
    data = dict(core)
    data["report_sha256"] = report_digest(core)
    return json.dumps(data, indent=2, ensure_ascii=False)


def _md_cell(value: Any) -> str:
    text = "" if value is None else str(value)
    return text.replace("|", "\\|").replace("\n", " ")


def to_markdown(core: dict[str, Any]) -> str:
    case = core["case"]
    lines = [
        f"# Informe forense: {case['title']}",
        "",
        f"- **Caso:** `{case['id']}`",
        f"- **Generado:** {core['generated_at']} por {core['generated_by']}",
        f"- **SHA-256 del informe:** `{report_digest(core)}`",
        "",
        "## Resumen",
        "",
        f"- Evidencias: {core['summary']['evidence_count']}",
        f"- Eventos normalizados: {core['summary']['event_count']} (sin parsear: {core['summary']['unparsed_count']})",
        f"- Hallazgos: {core['summary']['finding_count']}",
    ]
    for sev in ("critical", "high", "medium", "low"):
        lines.append(f"  - {SEVERITY_LABELS[sev]}: {core['summary']['severity_counts'].get(sev, 0)}")
    lines += ["", "## Verificación de integridad", ""]
    verification = core["verification"]
    lines.append(f"- Resultado: {'CORRECTA' if verification['ok'] else 'FALLIDA'}")
    lines.append(f"- Entradas del ledger: {verification['ledger']['entries']}")
    lines.append(f"- Cabeza del ledger: `{verification['ledger'].get('head_hash')}`")
    lines.append(f"- Verificado en: {verification['verified_at']}")
    if verification["errors"]:
        lines.append("- Errores:")
        lines.extend(f"  - {e}" for e in verification["errors"])
    lines += ["", "## Evidencia", ""]
    lines.append("| ID | Archivo | Fuente | Tamaño | SHA-256 |")
    lines.append("|---|---|---|---|---|")
    for ev in core["evidence"]:
        lines.append(
            f"| {_md_cell(ev['evidence_id'])} | {_md_cell(ev['filename'])} | {_md_cell(ev['source_kind'])} | "
            f"{_md_cell(ev.get('size'))} | `{_md_cell(ev.get('sha256'))}` |"
        )
    lines += ["", "## Hallazgos", ""]
    if not core["findings"]:
        lines.append("No se registraron hallazgos con el paquete de reglas actual.")
    for idx, finding in enumerate(core["findings"], start=1):
        lines.append(
            f"### {idx}. [{finding['severity_label']}] {finding['title']} (`{finding['id']}`)"
        )
        lines.append("")
        lines.append(f"- Regla: `{finding['rule_id']}@v{finding['rule_version']}`")
        lines.append(f"- Triage: {finding['status_label']}")
        lines.append(f"- Explicación: {finding['explanation']}")
        for event in finding["events"]:
            refs = ", ".join(
                f"línea {r.get('line_no')} (offset {r.get('offset')})" for r in event.get("line_refs", [])
            )
            lines.append(
                f"- Evento `{event['evidence_id']}:{event['line_no']}` — {event.get('user') or 'sistema'} "
                f"{event.get('action') or 'evento'} → {event.get('target') or '—'} [{refs}]"
            )
            lines.append(f"  - `{_md_cell(event.get('raw'))}`")
        if finding["notes"]:
            lines.append("- Notas:")
            for note in finding["notes"]:
                lines.append(f"  - {note['ts']} — {note['actor']}: {note['body']}")
        lines.append("")
    if core["notes"]:
        lines += ["## Notas del caso", ""]
        for note in core["notes"]:
            lines.append(f"- {note['ts']} — {note['actor']}: {note['body']}")
        lines.append("")
    return "\n".join(lines)


HTML_STYLE = """
:root { color-scheme: light; }
* { box-sizing: border-box; }
body { margin: 0; background: #f4f1ea; color: #1c1a16; font-family: Georgia, 'Times New Roman', serif; line-height: 1.55; }
main { max-width: 920px; margin: 0 auto; padding: 48px 28px 80px; background: #fffdf8; box-shadow: 0 0 0 1px #d9d2c3; }
h1 { font-size: 2rem; margin: 0 0 8px; letter-spacing: -0.02em; }
h2 { font-size: 1.35rem; margin: 40px 0 12px; padding-bottom: 6px; border-bottom: 2px solid #1c1a16; }
h3 { font-size: 1.08rem; margin: 26px 0 8px; }
.meta { font-family: ui-monospace, 'SFMono-Regular', Menlo, monospace; font-size: 0.8rem; color: #575044; }
.badge { display: inline-block; padding: 1px 8px; border-radius: 3px; font-family: ui-monospace, monospace; font-size: 0.72rem; text-transform: uppercase; letter-spacing: 0.05em; border: 1px solid currentColor; }
.sev-critical { color: #8f1d14; background: #fbe4df; }
.sev-high { color: #8a4b00; background: #fcefd9; }
.sev-medium { color: #5c5a00; background: #f5f3cf; }
.sev-low { color: #1f5030; background: #e0f0e3; }
table { width: 100%; border-collapse: collapse; font-size: 0.9rem; }
th, td { text-align: left; padding: 7px 8px; border-bottom: 1px solid #d9d2c3; vertical-align: top; }
th { font-family: ui-monospace, monospace; font-size: 0.72rem; text-transform: uppercase; letter-spacing: 0.05em; color: #575044; }
code, pre { font-family: ui-monospace, 'SFMono-Regular', Menlo, monospace; }
code { font-size: 0.85em; background: #f1ece1; padding: 1px 4px; word-break: break-all; }
pre { background: #f1ece1; padding: 10px 12px; overflow-x: auto; font-size: 0.82rem; white-space: pre-wrap; word-break: break-word; }
.finding { border: 1px solid #d9d2c3; padding: 16px 18px; margin: 16px 0; }
.finding h3 { margin-top: 0; }
.ok { color: #1f5030; font-weight: bold; }
.fail { color: #8f1d14; font-weight: bold; }
ul { padding-left: 20px; }
@media print { body { background: #fff; } main { box-shadow: none; padding: 0; } }
"""


def to_html(core: dict[str, Any]) -> str:
    esc = lambda v: html.escape("" if v is None else str(v))  # noqa: E731
    case = core["case"]
    v = core["verification"]
    parts = [
        "<!DOCTYPE html>",
        '<html lang="es"><head><meta charset="utf-8">',
        f"<title>Informe forense — {esc(case['title'])}</title>",
        f"<style>{HTML_STYLE}</style></head><body><main>",
        f"<h1>{esc(case['title'])}</h1>",
        f'<p class="meta">Caso {esc(case["id"])} · Generado {esc(core["generated_at"])} por {esc(core["generated_by"])}<br>SHA-256 del informe: {esc(report_digest(core))}</p>',
        "<h2>Resumen</h2>",
        f"<p>Evidencias: <strong>{core['summary']['evidence_count']}</strong> · Eventos: <strong>{core['summary']['event_count']}</strong> · Hallazgos: <strong>{core['summary']['finding_count']}</strong></p>",
        "<p>"
        + " ".join(
            f'<span class="badge sev-{sev}">{esc(SEVERITY_LABELS[sev])}: {core["summary"]["severity_counts"].get(sev, 0)}</span>'
            for sev in ("critical", "high", "medium", "low")
        )
        + "</p>",
        "<h2>Verificación de integridad</h2>",
        f"<p class=\"{'ok' if v['ok'] else 'fail'}\">{'Integridad verificada' if v['ok'] else 'Verificación fallida'}</p>",
        f"<p>Entradas del ledger: {v['ledger']['entries']} · Cabeza: <code>{esc(v['ledger'].get('head_hash'))}</code></p>",
    ]
    if v["errors"]:
        parts.append("<ul>" + "".join(f"<li>{esc(e)}</li>" for e in v["errors"]) + "</ul>")
    parts.append("<h2>Evidencia</h2><table><thead><tr><th>ID</th><th>Archivo</th><th>Fuente</th><th>Tamaño</th><th>SHA-256</th></tr></thead><tbody>")
    for ev in core["evidence"]:
        parts.append(
            f"<tr><td>{esc(ev['evidence_id'])}</td><td>{esc(ev['filename'])}</td><td>{esc(ev['source_kind'])}</td>"
            f"<td>{esc(ev.get('size'))}</td><td><code>{esc(ev.get('sha256'))}</code></td></tr>"
        )
    parts.append("</tbody></table><h2>Hallazgos</h2>")
    if not core["findings"]:
        parts.append("<p>No se registraron hallazgos con el paquete de reglas actual.</p>")
    for finding in core["findings"]:
        parts.append(
            f'<section class="finding"><h3><span class="badge sev-{esc(finding["severity"])}">{esc(finding["severity_label"])}</span> {esc(finding["title"])}</h3>'
        )
        parts.append(
            f'<p class="meta">Hallazgo {esc(finding["id"])} · Regla {esc(finding["rule_id"])}@v{esc(finding["rule_version"])} · Triage: {esc(finding["status_label"])}</p>'
        )
        parts.append(f"<p>{esc(finding['explanation'])}</p>")
        for event in finding["events"]:
            parts.append(
                f'<p class="meta">Evento {esc(event["evidence_id"])}:{esc(event["line_no"])} — {esc(event.get("user") or "sistema")} · {esc(event.get("action") or "evento")} · {esc(event.get("target") or "—")}</p>'
            )
            parts.append(f"<pre>{esc(event.get('raw'))}</pre>")
        for note in finding["notes"]:
            parts.append(
                f'<p><strong>Nota</strong> ({esc(note["ts"])}, {esc(note["actor"])}): {esc(note["body"])}</p>'
            )
        parts.append("</section>")
    if core["notes"]:
        parts.append("<h2>Notas del caso</h2><ul>")
        for note in core["notes"]:
            parts.append(f"<li>{esc(note['ts'])} — {esc(note['actor'])}: {esc(note['body'])}</li>")
        parts.append("</ul>")
    parts.append("</main></body></html>")
    return "\n".join(parts)


FORMATS = {"json": "json", "md": "md", "html": "html"}


def render_report(core: dict[str, Any], fmt: str) -> str:
    fmt = (fmt or "json").lower()
    if fmt not in FORMATS:
        raise ValidationError("Formato de informe no soportado. Usa: json, md, html")
    if fmt == "json":
        return to_json(core)
    if fmt == "md":
        return to_markdown(core)
    return to_html(core)


def export_report(
    settings: Settings,
    index: IndexDB,
    store: CaseStore,
    case_id: str,
    fmt: str,
    actor: str,
) -> dict[str, Any]:
    fmt = (fmt or "json").lower()
    if fmt not in FORMATS:
        raise ValidationError("Formato de informe no soportado. Usa: json, md, html")
    core = build_report_core(settings, index, store, case_id, generated_by=actor)
    content = render_report(core, fmt)
    data = content.encode("utf-8")
    digest = __import__("hashlib").sha256(data).hexdigest()
    exports_dir = store.case_dir(case_id) / "exports"
    exports_dir.mkdir(exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"informe_{case_id}_{stamp}.{FORMATS[fmt]}"
    path = exports_dir / filename
    path.write_bytes(data)
    entry = store.append_ledger(
        case_id,
        actor,
        "REPORT_EXPORTED",
        {"filename": filename, "format": fmt, "sha256": digest, "size": len(data)},
    )
    return {
        "filename": filename,
        "path": str(path),
        "sha256": digest,
        "ledger_seq": entry["seq"],
        "content": content,
        "format": fmt,
    }
