from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
from pathlib import Path
from typing import Any

from .ai import OpenAICompatibleProvider, ai_status, run_ai_task
from .auth import ROLE_LABELS, ROLES, AuthDB
from .config import Settings, load_settings
from .errors import MinisocError
from .index import TRIAGE_STATUSES, IndexDB
from .reports import SEVERITY_LABELS, export_report
from .store import SOURCE_KINDS, CaseStore
from .util import human_size


def _actor(args: argparse.Namespace) -> str:
    return getattr(args, "actor", None) or os.environ.get("MINISOC_ACTOR") or getpass.getuser()


def _context(args: argparse.Namespace) -> tuple[Settings, CaseStore, IndexDB, AuthDB]:
    settings = load_settings(getattr(args, "data_dir", None))
    store = CaseStore(settings)
    index = IndexDB(settings, store)
    auth = AuthDB(settings)
    return settings, store, index, auth


def _print_json(data: Any) -> None:
    print(json.dumps(data, indent=2, ensure_ascii=False, default=str))


def _prompt_password(confirm: bool = True) -> str:
    first = getpass.getpass("Contraseña: ")
    if confirm:
        second = getpass.getpass("Repite la contraseña: ")
        if first != second:
            raise MinisocError("Las contraseñas no coinciden")
    return first


# ---------- commands ----------


def cmd_case_new(args: argparse.Namespace) -> int:
    _, store, index, _ = _context(args)
    case = store.create_case(args.title, args.description or "", actor=_actor(args))
    index.sync_case(case["id"])
    print(f"✓ Caso creado: {case['id']} — {case['title']}")
    return 0


def cmd_case_list(args: argparse.Namespace) -> int:
    _, store, index, _ = _context(args)
    index.rebuild_all()
    cases = index.list_cases()
    if args.json:
        _print_json(cases)
        return 0
    if not cases:
        print("No hay casos. Crea uno con: minisoc case new \"Título\"")
        return 0
    print(f"{'ID':<16} {'TÍTULO':<34} {'EVID.':>6} {'EVENTOS':>8} {'HALLAZGOS':>10}")
    for c in cases:
        title = (c["title"] or "")[:33]
        print(
            f"{c['case_id']:<16} {title:<34} {c['evidence_count']:>6} {c['event_count']:>8} {c['finding_count']:>10}"
        )
    return 0


def cmd_ingest(args: argparse.Namespace) -> int:
    _, store, index, _ = _context(args)
    path = Path(args.file)
    if not path.is_file():
        raise MinisocError(f"Archivo no encontrado: {path}")
    with open(path, "rb") as fh:
        result = store.ingest_evidence(
            args.case_id,
            path.name,
            fh,
            source_kind=args.kind,
            notes=args.notes or "",
            actor=_actor(args),
            source_path=str(path.resolve()),
        )
    if result.get("duplicate"):
        print(f"= Evidencia duplicada (mismo sha256): {result['evidence_id']}")
    else:
        print(
            f"✓ Evidencia ingerida: {result['evidence_id']} — {result['filename']} "
            f"({result['source_kind']}, {human_size(result['size'])})"
        )
        print(f"  sha256: {result['sha256']}")
    index.sync_case(args.case_id)
    stats = index.case_stats(args.case_id)
    print(f"  Eventos indexados: {stats['event_count']} · Hallazgos: {stats['finding_count']}")
    return 0


def cmd_reindex(args: argparse.Namespace) -> int:
    _, _, index, _ = _context(args)
    if args.case_id:
        index.sync_case(args.case_id)
        print(f"✓ Caso reindexado: {args.case_id}")
    else:
        index.rebuild_all()
        print(f"✓ Índice reconstruido ({len(index.list_cases())} casos)")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    _, store, _, _ = _context(args)
    case_ids = [args.case_id] if args.case_id else store.list_case_ids()
    if not case_ids:
        print("No hay casos para verificar")
        return 0
    results = [store.verify_case(cid, record=args.record, actor=_actor(args)) for cid in case_ids]
    if args.json:
        _print_json(results if len(results) > 1 else results[0])
        return 0 if all(r["ok"] for r in results) else 1
    ok_all = True
    for result in results:
        marker = "✓" if result["ok"] else "✗"
        print(
            f"{marker} {result['case_id']}: {'integridad verificada' if result['ok'] else 'VERIFICACIÓN FALLIDA'} "
            f"({len(result['evidence'])} evidencias, {result['ledger']['entries']} entradas en ledger)"
        )
        print(f"  cabeza ledger: {result['ledger'].get('head_hash')}")
        for error in result["errors"]:
            print(f"  error: {error}")
        for warning in result["warnings"]:
            print(f"  aviso: {warning}")
        ok_all = ok_all and result["ok"]
    return 0 if ok_all else 1


def cmd_events(args: argparse.Namespace) -> int:
    _, _, index, _ = _context(args)
    result = index.list_events(
        args.case_id,
        q=args.q,
        user=args.user,
        source=args.source,
        action=args.action,
        evidence_id=args.evidence,
        limit=args.limit,
        offset=args.offset,
    )
    if args.json:
        _print_json(result)
        return 0
    print(f"{result['total']} eventos (mostrando {len(result['events'])})")
    for ev in result["events"]:
        ts = ev.get("ts_utc") or "sin-fecha"
        who = ev.get("user") or "-"
        action = ev.get("action") or ("sin parsear" if not ev.get("parsed") else "-")
        target = ev.get("target") or ""
        print(f"[{ev['id']:>4}] {ts}  {ev['evidence_id']}:{ev['line_no']:<4} {ev['source_kind']:<8} {who:<10} {action:<22} {target[:50]}")
    return 0


def cmd_findings(args: argparse.Namespace) -> int:
    _, _, index, _ = _context(args)
    findings = index.list_findings(args.case_id, severity=args.severity, status=args.status)
    if args.json:
        _print_json(findings)
        return 0
    if not findings:
        print("Sin hallazgos con el paquete de reglas actual")
        return 0
    for f in findings:
        print(
            f"{f['id']}  [{SEVERITY_LABELS.get(f['severity'], f['severity']):<7}] "
            f"{f['title']}  ({f['rule_id']}@v{f['rule_version']}) — {f['status_label']}"
        )
    return 0


def cmd_show(args: argparse.Namespace) -> int:
    _, _, index, _ = _context(args)
    finding = index.get_finding(args.case_id, args.finding_id)
    if args.json:
        _print_json(finding)
        return 0
    print(f"{finding['title']} — {finding['id']}")
    print(f"Severidad: {SEVERITY_LABELS.get(finding['severity'])} · Regla {finding['rule_id']}@v{finding['rule_version']} · Triage: {finding['status_label']}")
    print(finding["explanation"])
    print("\nEventos:")
    for ev in finding["events"]:
        print(f"  {ev['evidence_id']}:{ev['line_no']} [{ev.get('ts_utc')}] {ev.get('user')} {ev.get('action')} -> {ev.get('target')}")
        print(f"    {ev.get('raw')}")
    if finding["notes"]:
        print("\nNotas:")
        for note in finding["notes"]:
            print(f"  {note['ts']} {note['actor']}: {note['body']}")
    return 0


def cmd_note(args: argparse.Namespace) -> int:
    _, _, index, _ = _context(args)
    note = index.record_note(args.case_id, _actor(args), args.text, finding_id=args.finding)
    print(f"✓ Nota registrada (ledger seq {note['seq']})")
    return 0


def cmd_triage(args: argparse.Namespace) -> int:
    _, _, index, _ = _context(args)
    result = index.set_triage(args.case_id, _actor(args), args.finding_id, args.status)
    print(f"✓ {result['finding_id']} → {result['label']} (ledger seq {result['ledger_seq']})")
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    settings, store, index, _ = _context(args)
    exported = export_report(settings, index, store, args.case_id, args.format, _actor(args))
    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(exported["content"], encoding="utf-8")
        print(f"✓ Informe escrito en {out_path}")
    else:
        print(f"✓ Informe exportado en {exported['path']}")
    print(f"  sha256: {exported['sha256']} · ledger seq {exported['ledger_seq']}")
    return 0


def cmd_ai(args: argparse.Namespace) -> int:
    settings, store, index, _ = _context(args)
    action = args.ai_command
    if action == "status":
        status = ai_status(settings)
        if args.json:
            _print_json(status)
        else:
            state = "disponible" if status["available"] else "no disponible"
            print(f"IA local: {state} · modelo {status['model']} · {status['base_url']}")
            if not status["available"]:
                print(f"  {status['detail']}")
        return 0
    if action == "summary":
        kind, question = "summary", None
    elif action == "ask":
        kind, question = "ask", args.question
    elif action == "next":
        kind, question = "next_steps", None
    else:
        raise MinisocError("Subcomando de IA inválido")
    provider = None
    if args.model or args.base_url:
        provider = OpenAICompatibleProvider(
            args.base_url or settings.ai_base_url,
            args.model or settings.ai_model,
            settings.ai_timeout,
            api_key=settings.ai_api_key,
        )
    record = run_ai_task(
        settings, index, store, args.case_id, kind, _actor(args), question=question, provider=provider
    )
    if args.json:
        _print_json(record)
        return 0
    result = record["result"]
    print(f"Borrador IA ({record['model']}, {record['duration_ms']} ms) — no es evidencia")
    if kind == "summary":
        print("\n" + result["summary"] + "\n")
        for item in result["highlights"]:
            flag = " [SIN CITA VÁLIDA]" if item["unbacked"] else ""
            print(f"- {item['claim']} ({', '.join(item['citations']) or 'sin citas'}){flag}")
        for uncertainty in result["uncertainties"]:
            print(f"  ? {uncertainty}")
    elif kind == "ask":
        print("\n" + result["answer"] + "\n")
        print("Citas: " + (", ".join(result["citations"]) or "(ninguna)"))
        if result["invalid_citations"]:
            print("Citas inválidas descartadas: " + ", ".join(result["invalid_citations"]))
        if result["insufficient_evidence"]:
            print("El modelo indica evidencia insuficiente.")
    else:
        for step in result["steps"]:
            flag = " [SIN CITA VÁLIDA]" if step["unbacked"] else ""
            print(f"- {step['action']} ({', '.join(step['citations']) or 'sin citas'}){flag}")
            if step["rationale"]:
                print(f"  {step['rationale']}")
    if record["invalid_citations"]:
        print(f"Aviso: se descartaron citas inexistentes: {', '.join(record['invalid_citations'])}")
    return 0


def cmd_user(args: argparse.Namespace) -> int:
    _, _, _, auth = _context(args)
    action = args.user_command
    if action == "create":
        if args.password_stdin:
            password = sys.stdin.readline().rstrip("\n")
        else:
            password = _prompt_password(confirm=True)
        user = auth.create_user(args.username, password, args.role)
        print(f"✓ Usuario creado: {user['username']} ({ROLE_LABELS.get(user['role'], user['role'])})")
        return 0
    if action == "list":
        users = auth.list_users()
        if not users:
            print("No hay usuarios. Crea uno con: minisoc user create admin --role admin")
            return 0
        for u in users:
            print(f"{u['id']:>3}  {u['username']:<20} {u['role']:<8} {u['created_at']}")
        return 0
    if action == "passwd":
        if args.password_stdin:
            password = sys.stdin.readline().rstrip("\n")
        else:
            password = _prompt_password(confirm=True)
        auth.set_password(args.username, password)
        print(f"✓ Contraseña actualizada: {args.username}")
        return 0
    if action == "role":
        user = auth.set_role(args.username, args.role)
        print(f"✓ {user['username']} → {user['role']}")
        return 0
    if action == "delete":
        auth.delete_user(args.username)
        print(f"✓ Usuario eliminado: {args.username}")
        return 0
    raise MinisocError("Subcomando de usuario inválido")


def cmd_web(args: argparse.Namespace) -> int:
    settings = load_settings(args.data_dir)
    from .web.app import create_app

    app = create_app(settings)
    import uvicorn

    print(f"Mini-SOC Forense · http://{args.host}:{args.port}")
    uvicorn.run(app, host=args.host, port=args.port, log_level="info")
    return 0


# ---------- parser ----------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="minisoc",
        description="Mini-SOC Forense: expediente forense local para logs Linux",
    )
    parser.add_argument("--data-dir", help="Directorio de datos (por defecto var/)")
    sub = parser.add_subparsers(dest="command", required=True)

    case = sub.add_parser("case", help="Gestionar casos")
    case_sub = case.add_subparsers(dest="case_command", required=True)
    p = case_sub.add_parser("new", help="Crear un caso")
    p.add_argument("title")
    p.add_argument("--description", "-d", default="")
    p.add_argument("--actor", default=None)
    p.set_defaults(func=cmd_case_new)
    p = case_sub.add_parser("list", help="Listar casos")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_case_list)

    p = sub.add_parser("ingest", help="Ingerir un archivo de log en un caso")
    p.add_argument("case_id")
    p.add_argument("file")
    p.add_argument("--kind", choices=("auto",) + SOURCE_KINDS, default="auto")
    p.add_argument("--notes", default="")
    p.add_argument("--actor", default=None)
    p.set_defaults(func=cmd_ingest)

    p = sub.add_parser("reindex", help="Reconstruir el índice derivado")
    p.add_argument("case_id", nargs="?")
    p.set_defaults(func=cmd_reindex)

    p = sub.add_parser("verify", help="Verificar integridad de evidencia y ledger")
    p.add_argument("case_id", nargs="?")
    p.add_argument("--record", action="store_true", help="Registrar la verificación en el ledger")
    p.add_argument("--json", action="store_true")
    p.add_argument("--actor", default=None)
    p.set_defaults(func=cmd_verify)

    p = sub.add_parser("events", help="Listar/buscar eventos")
    p.add_argument("case_id")
    p.add_argument("--q", default=None)
    p.add_argument("--user", default=None)
    p.add_argument("--source", default=None)
    p.add_argument("--action", default=None)
    p.add_argument("--evidence", default=None)
    p.add_argument("--limit", type=int, default=50)
    p.add_argument("--offset", type=int, default=0)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_events)

    p = sub.add_parser("findings", help="Listar hallazgos")
    p.add_argument("case_id")
    p.add_argument("--severity", choices=("critical", "high", "medium", "low"))
    p.add_argument("--status", choices=TRIAGE_STATUSES)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_findings)

    p = sub.add_parser("show", help="Ver detalle de un hallazgo")
    p.add_argument("case_id")
    p.add_argument("finding_id")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_show)

    p = sub.add_parser("note", help="Añadir una nota al ledger")
    p.add_argument("case_id")
    p.add_argument("text")
    p.add_argument("--finding", default=None)
    p.add_argument("--actor", default=None)
    p.set_defaults(func=cmd_note)

    p = sub.add_parser("triage", help="Cambiar estado de triage de un hallazgo")
    p.add_argument("case_id")
    p.add_argument("finding_id")
    p.add_argument("status", choices=TRIAGE_STATUSES)
    p.add_argument("--actor", default=None)
    p.set_defaults(func=cmd_triage)

    p = sub.add_parser("report", help="Exportar informe del caso")
    p.add_argument("case_id")
    p.add_argument("--format", choices=("json", "md", "html"), default="md")
    p.add_argument("--output", "-o", default=None)
    p.add_argument("--actor", default=None)
    p.set_defaults(func=cmd_report)

    ai = sub.add_parser("ai", help="Copiloto IA local")
    ai_sub = ai.add_subparsers(dest="ai_command", required=True)
    p = ai_sub.add_parser("status", help="Estado del proveedor local")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_ai)
    for name, help_text in (
        ("summary", "Generar resumen borrador del caso"),
        ("next", "Sugerir próximos pasos"),
    ):
        p = ai_sub.add_parser(name, help=help_text)
        p.add_argument("case_id")
        p.add_argument("--model", default=None)
        p.add_argument("--base-url", default=None)
        p.add_argument("--actor", default=None)
        p.add_argument("--json", action="store_true")
        p.set_defaults(func=cmd_ai)
    p = ai_sub.add_parser("ask", help="Preguntar al copiloto sobre el caso")
    p.add_argument("case_id")
    p.add_argument("question")
    p.add_argument("--model", default=None)
    p.add_argument("--base-url", default=None)
    p.add_argument("--actor", default=None)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_ai)

    user = sub.add_parser("user", help="Gestionar usuarios locales")
    user_sub = user.add_subparsers(dest="user_command", required=True)
    p = user_sub.add_parser("create", help="Crear usuario")
    p.add_argument("username")
    p.add_argument("--role", choices=ROLES, default="viewer")
    p.add_argument("--password-stdin", action="store_true")
    p.set_defaults(func=cmd_user)
    p = user_sub.add_parser("list", help="Listar usuarios")
    p.set_defaults(func=cmd_user)
    p = user_sub.add_parser("passwd", help="Cambiar contraseña")
    p.add_argument("username")
    p.add_argument("--password-stdin", action="store_true")
    p.set_defaults(func=cmd_user)
    p = user_sub.add_parser("role", help="Cambiar rol")
    p.add_argument("username")
    p.add_argument("role", choices=ROLES)
    p.set_defaults(func=cmd_user)
    p = user_sub.add_parser("delete", help="Eliminar usuario")
    p.add_argument("username")
    p.set_defaults(func=cmd_user)

    p = sub.add_parser("web", help="Iniciar la aplicación web")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8000)
    p.set_defaults(func=cmd_web)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args) or 0)
    except MinisocError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\nCancelado", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
