from __future__ import annotations

import math
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlencode

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.responses import (
    FileResponse,
    HTMLResponse,
    JSONResponse,
    PlainTextResponse,
    RedirectResponse,
    Response,
)
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.exceptions import HTTPException as StarletteHTTPException

from ..ai import ai_status, run_ai_task
from ..auth import ROLE_LABELS, AuthDB, sign_session, verify_session
from ..config import Settings, load_settings
from ..errors import AIServiceError, MinisocError, NotFoundError, ValidationError
from ..index import TRIAGE_LABELS, TRIAGE_STATUSES, IndexDB
from ..reports import (
    SEVERITY_LABELS,
    build_report_core,
    export_report,
    report_digest,
)
from ..store import SOURCE_KINDS, CaseStore
from ..util import human_size, utcnow

COOKIE_NAME = "minisoc_session"
SEV_ORDER = ("critical", "high", "medium", "low")


@dataclass
class AppContext:
    settings: Settings
    store: CaseStore
    index: IndexDB
    auth: AuthDB
    ai_provider_factory: Any = None


def _safe_next(value: str | None) -> str:
    if value and value.startswith("/") and not value.startswith("//"):
        return value
    return "/cases"


def _redirect_with_message(url: str, ok: str | None = None, err: str | None = None) -> RedirectResponse:
    base, has_fragment, fragment = url.partition("#")
    sep = "&" if "?" in base else "?"
    params = {}
    if ok:
        params["ok"] = ok
    if err:
        params["err"] = err
    target = f"{base}{sep}{urlencode(params)}" if params else base
    if has_fragment:
        target += f"#{fragment}"
    return RedirectResponse(target, status_code=303)


def build_strata(events: list[dict[str, Any]], findings: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Construye el perfil estratigráfico del caso (SVG rects) a partir de eventos y hallazgos."""
    if not events:
        return None
    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    event_sev: dict[int, str] = {}
    for finding in findings:
        for event_id in finding["event_ids"]:
            current = event_sev.get(event_id)
            if current is None or rank[finding["severity"]] < rank[current]:
                event_sev[event_id] = finding["severity"]
    ordered = sorted(events, key=lambda e: e["id"])
    max_bins = 60
    if len(ordered) <= max_bins:
        bins: list[list[dict[str, Any]]] = [[e] for e in ordered]
    else:
        chunk = math.ceil(len(ordered) / max_bins)
        bins = [ordered[i : i + chunk] for i in range(0, len(ordered), chunk)]
    max_total = max(len(b) for b in bins)
    width, height = 720.0, 132.0
    rects: list[dict[str, Any]] = []
    categories = ("neutral", "low", "medium", "high", "critical")
    total_counts = {c: 0 for c in categories}
    col_w = width / len(bins)
    baseline_y = height
    for idx, bucket in enumerate(bins):
        counts = {c: 0 for c in categories}
        for event in bucket:
            cat = event_sev.get(event["id"], "neutral")
            counts[cat] += 1
            total_counts[cat] += 1
        total = len(bucket)
        stack_height = max(3.0, (total / max_total) * height)
        y = baseline_y - stack_height
        for cat in categories:
            n = counts[cat]
            if not n:
                continue
            seg_h = (n / total) * stack_height
            rects.append(
                {
                    "x": round(idx * col_w, 3),
                    "y": round(y, 3),
                    "w": round(col_w + 0.25, 3),
                    "h": round(seg_h, 3),
                    "cls": f"stratum-{cat}",
                    "title": f"Tramo {idx + 1}: {n} evento(s) {cat}",
                }
            )
            y += seg_h
    first_ts = next((e.get("ts_utc") for e in ordered if e.get("ts_utc")), None)
    last_ts = next((e.get("ts_utc") for e in reversed(ordered) if e.get("ts_utc")), None)
    return {
        "rects": rects,
        "counts": total_counts,
        "total": len(ordered),
        "bins": len(bins),
        "first_ts": first_ts,
        "last_ts": last_ts,
    }


def create_app(settings: Settings | None = None, ai_provider_factory: Any = None) -> FastAPI:
    settings = settings or load_settings()
    store = CaseStore(settings)
    index = IndexDB(settings, store)
    auth = AuthDB(settings)
    index.rebuild_all()
    ctx = AppContext(settings, store, index, auth, ai_provider_factory)

    web_dir = Path(__file__).resolve().parent
    templates = Jinja2Templates(directory=str(web_dir / "templates"))

    def fmt_ts(value: str | None) -> str:
        if not value:
            return "—"
        return str(value).replace("T", " ").replace("Z", " UTC")

    def fmt_short_ts(value: str | None) -> str:
        if not value:
            return "—"
        return str(value)[:16].replace("T", " ")

    templates.env.filters["human_size"] = human_size
    templates.env.filters["fmt_ts"] = fmt_ts
    templates.env.filters["fmt_short_ts"] = fmt_short_ts
    templates.env.globals.update(
        SEVERITY_LABELS=SEVERITY_LABELS,
        SEV_ORDER=SEV_ORDER,
        TRIAGE_LABELS=TRIAGE_LABELS,
        TRIAGE_STATUSES=TRIAGE_STATUSES,
        ROLE_LABELS=ROLE_LABELS,
        SOURCE_KINDS=SOURCE_KINDS,
    )

    app = FastAPI(title="Mini-SOC Forense", docs_url=None, redoc_url=None, openapi_url=None)
    app.mount("/static", StaticFiles(directory=str(web_dir / "static")), name="static")

    ai_cache: dict[str, Any] = {"key": None, "at": 0.0, "value": None}

    def get_ai_status() -> dict[str, Any]:
        key = (settings.ai_enabled, settings.ai_base_url, settings.ai_model)
        now = time.monotonic()
        if ai_cache["key"] == key and now - ai_cache["at"] < 20:
            return ai_cache["value"]
        value = ai_status(settings)
        ai_cache.update({"key": key, "at": now, "value": value})
        return value

    def load_case(case_id: str) -> dict[str, Any]:
        try:
            case = store.get_case(case_id)
        except (NotFoundError, ValidationError) as exc:
            raise HTTPException(status_code=404, detail="Caso no encontrado") from exc
        try:
            index.case_row(case_id)
        except NotFoundError:
            index.sync_case(case_id)
        return case

    def render(
        request: Request,
        template: str,
        *,
        case: dict[str, Any] | None = None,
        status_code: int = 200,
        **extra: Any,
    ) -> HTMLResponse:
        user = getattr(request.state, "user", None)
        context: dict[str, Any] = {
            "request": request,
            "user": user,
            "current_case": case,
            "case": case,
            "ok_message": request.query_params.get("ok"),
            "error_message": request.query_params.get("err"),
        }
        context.update(extra)
        return templates.TemplateResponse(request, template, context, status_code=status_code)

    def require_role(request: Request, *roles: str) -> dict[str, Any]:
        user = getattr(request.state, "user", None)
        if not user:
            raise HTTPException(status_code=401, detail="Autenticación requerida")
        if user["role"] not in roles:
            raise HTTPException(status_code=403, detail="No tienes permisos para esta acción")
        return user

    def resolve_citations(case_id: str, refs: list[str]) -> list[dict[str, Any]]:
        resolved = []
        for ref in refs:
            info = index.resolve_ref(case_id, ref)
            if not info:
                continue
            if ref.startswith("finding:"):
                fid = ref.split(":", 1)[1]
                resolved.append(
                    {
                        "ref": ref,
                        "kind": "finding",
                        "label": fid,
                        "title": info.get("title") or "Hallazgo",
                        "url": f"/cases/{case_id}/findings/{fid}",
                    }
                )
            else:
                evidence_id = info["evidence_id"]
                line_no = info["line_no"]
                resolved.append(
                    {
                        "ref": ref,
                        "kind": "event",
                        "label": f"{evidence_id}:{line_no}",
                        "title": " ".join(
                            str(x) for x in [info.get("user"), info.get("action"), info.get("target")] if x
                        )
                        or "Evento",
                        "url": f"/cases/{case_id}/events?evidence={evidence_id}&line={line_no}",
                    }
                )
        return resolved

    def enrich_ai_record(case_id: str, record: dict[str, Any]) -> dict[str, Any]:
        result = record.get("result")
        if not result:
            return record
        result = dict(result)
        if record["kind"] == "summary":
            result["highlights"] = [
                {**item, "resolved_citations": resolve_citations(case_id, item["citations"])}
                for item in result.get("highlights", [])
            ]
        elif record["kind"] == "ask":
            result["resolved_citations"] = resolve_citations(case_id, result.get("citations", []))
        elif record["kind"] == "next_steps":
            result["steps"] = [
                {**item, "resolved_citations": resolve_citations(case_id, item["citations"])}
                for item in result.get("steps", [])
            ]
        return {**record, "result": result}

    # ---------- middleware ----------
    @app.middleware("http")
    async def auth_and_headers(request: Request, call_next):
        path = request.url.path
        public = path == "/login" or path.startswith("/static/") or path == "/health"
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            origin = request.headers.get("origin")
            if origin:
                expected = f"{request.url.scheme}://{request.url.netloc}"
                if origin.rstrip("/") != expected:
                    return PlainTextResponse("Origen no permitido", status_code=403)
        user = None
        token = request.cookies.get(COOKIE_NAME)
        if token:
            username = verify_session(settings.secret_key, token)
            if username:
                user = auth.get_user(username)
        request.state.user = user
        if not user and not public:
            if request.headers.get("hx-request"):
                return Response(status_code=401, headers={"HX-Redirect": "/login"})
            next_url = path + (f"?{request.url.query}" if request.url.query else "")
            return RedirectResponse(f"/login?next={quote(next_url, safe='')}", status_code=303)
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
            "script-src 'self'; font-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
        )
        return response

    # ---------- error handlers ----------
    @app.exception_handler(StarletteHTTPException)
    async def http_exception_handler(request: Request, exc: StarletteHTTPException):
        if exc.status_code == 401:
            return RedirectResponse("/login", status_code=303)
        if exc.status_code == 404:
            return render(request, "error.html", status_code=404, code="404", title="No encontrado", message="La página o el recurso solicitado no existe.")
        if exc.status_code == 403:
            return render(request, "error.html", status_code=403, code="403", title="Acceso restringido", message=str(exc.detail or "No tienes permisos para esta acción."))
        return render(request, "error.html", status_code=exc.status_code, code=str(exc.status_code), title="Error", message=str(exc.detail))

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(request: Request, exc: RequestValidationError):
        return RedirectResponse("/cases?err=" + quote("Solicitud inválida"), status_code=303)

    @app.exception_handler(Exception)
    async def generic_exception_handler(request: Request, exc: Exception):
        print(f"[web] error inesperado: {type(exc).__name__}: {exc}")
        return render(request, "error.html", status_code=500, code="500", title="Error interno", message="Ocurrió un error inesperado. Revisa la consola del servidor.")

    # ---------- health ----------
    @app.get("/health")
    async def health():
        return JSONResponse({"status": "ok", "time": utcnow().isoformat()})

    # ---------- auth ----------
    @app.get("/login")
    async def login_page(request: Request):
        if getattr(request.state, "user", None):
            return RedirectResponse("/cases", status_code=303)
        return render(
            request,
            "login.html",
            error=None,
            next_url=_safe_next(request.query_params.get("next")),
            has_users=auth.count_users() > 0,
            ok_message=request.query_params.get("ok"),
            error_message=request.query_params.get("err"),
        )

    @app.post("/login")
    async def login_submit(request: Request):
        form = await request.form()
        username = str(form.get("username") or "").strip()
        password = str(form.get("password") or "")
        next_url = _safe_next(str(form.get("next") or "/cases"))
        user = auth.verify_credentials(username, password)
        if not user:
            return render(
                request,
                "login.html",
                status_code=401,
                error="Usuario o contraseña incorrectos.",
                next_url=next_url,
                has_users=auth.count_users() > 0,
                username_value=username,
            )
        token = sign_session(settings.secret_key, user["username"], hours=settings.session_hours)
        response = _redirect_with_message(next_url, ok=f"Sesión iniciada como {user['username']}")
        response.set_cookie(
            COOKIE_NAME,
            token,
            httponly=True,
            samesite="lax",
            max_age=settings.session_hours * 3600,
            path="/",
        )
        return response

    @app.post("/logout")
    async def logout(request: Request):
        if not getattr(request.state, "user", None):
            # El middleware ya redirige, pero por si acaso.
            return RedirectResponse("/login", status_code=303)
        response = _redirect_with_message("/login", ok="Sesión cerrada")
        response.delete_cookie(COOKIE_NAME, path="/")
        return response

    # ---------- cases ----------
    @app.get("/")
    async def root(request: Request):
        return RedirectResponse("/cases", status_code=303)

    @app.get("/cases")
    async def cases_page(request: Request):
        user = request.state.user
        cases = index.list_cases()
        return render(request, "cases.html", cases=cases, can_create=user["role"] in ("admin", "analyst"))

    @app.post("/cases")
    async def cases_create(request: Request):
        user = require_role(request, "admin", "analyst")
        form = await request.form()
        title = str(form.get("title") or "").strip()
        description = str(form.get("description") or "").strip()
        try:
            case = store.create_case(title, description, actor=user["username"])
        except MinisocError as exc:
            return _redirect_with_message("/cases", err=str(exc))
        index.sync_case(case["id"])
        return _redirect_with_message(f"/cases/{case['id']}", ok="Caso creado con ledger inicial")

    @app.get("/cases/{case_id}")
    async def case_dashboard(request: Request, case_id: str):
        case = load_case(case_id)
        stats = index.case_stats(case_id)
        findings = index.list_findings(case_id)
        evidence = index.list_evidence(case_id)
        all_events = index.list_events(case_id, limit=100000, offset=0)["events"]
        timeline = index.timeline(case_id, limit=8)
        verification = store.verify_case(case_id, record=False)
        strata = build_strata(all_events, findings)
        return render(
            request,
            "case_dashboard.html",
            case=case,
            stats=stats,
            findings=findings[:6],
            evidence=evidence,
            timeline=timeline,
            verification=verification,
            strata=strata,
            can_edit=request.state.user["role"] in ("admin", "analyst"),
        )

    # ---------- evidence ----------
    @app.get("/cases/{case_id}/evidence")
    async def evidence_page(request: Request, case_id: str):
        case = load_case(case_id)
        evidence = index.list_evidence(case_id)
        verification = store.verify_case(case_id, record=False)
        verify_map = {item["evidence_id"]: item for item in verification["evidence"]}
        return render(
            request,
            "evidence.html",
            case=case,
            evidence=evidence,
            verification=verification,
            verify_map=verify_map,
            can_edit=request.state.user["role"] in ("admin", "analyst"),
        )

    @app.post("/cases/{case_id}/evidence")
    async def evidence_upload(
        request: Request,
        case_id: str,
        file: UploadFile = File(...),
        source_kind: str = Form("auto"),
        notes: str = Form(""),
    ):
        user = require_role(request, "admin", "analyst")
        load_case(case_id)
        if not file.filename:
            return _redirect_with_message(f"/cases/{case_id}/evidence", err="Selecciona un archivo")
        try:
            result = store.ingest_evidence(
                case_id,
                file.filename,
                file.file,
                source_kind=source_kind if source_kind != "auto" else None,
                notes=notes,
                actor=user["username"],
            )
            index.sync_case(case_id)
        except MinisocError as exc:
            return _redirect_with_message(f"/cases/{case_id}/evidence", err=str(exc))
        finally:
            await file.close()
        if result.get("duplicate"):
            return _redirect_with_message(
                f"/cases/{case_id}/evidence",
                ok=f"La evidencia ya existía (mismo sha256): {result['evidence_id']}",
            )
        stats = index.case_stats(case_id)
        return _redirect_with_message(
            f"/cases/{case_id}/evidence",
            ok=f"Evidencia ingerida: {result['filename']} · {stats['event_count']} eventos · {stats['finding_count']} hallazgos",
        )

    @app.post("/cases/{case_id}/verify")
    async def verify_case_endpoint(request: Request, case_id: str):
        user = require_role(request, "admin", "analyst")
        load_case(case_id)
        form = await request.form()
        next_url = _safe_next(str(form.get("next") or f"/cases/{case_id}"))
        if not next_url.startswith(f"/cases/{case_id}"):
            next_url = f"/cases/{case_id}"
        result = store.verify_case(case_id, record=True, actor=user["username"])
        if result["ok"]:
            return _redirect_with_message(
                next_url,
                ok=f"Integridad verificada: {len(result['evidence'])} evidencias y ledger de {result['ledger']['entries']} entradas (registro #{result.get('recorded_seq')})",
            )
        first_error = result["errors"][0] if result["errors"] else "verificación fallida"
        return _redirect_with_message(next_url, err=f"Verificación FALLIDA: {first_error}")

    # ---------- events ----------
    @app.get("/cases/{case_id}/events")
    async def events_page(request: Request, case_id: str):
        case = load_case(case_id)
        q = (request.query_params.get("q") or "").strip()
        user_filter = request.query_params.get("user") or ""
        source = request.query_params.get("source") or ""
        action = request.query_params.get("action") or ""
        evidence_id = request.query_params.get("evidence") or ""
        line_raw = request.query_params.get("line") or ""
        line = int(line_raw) if line_raw.isdigit() else None
        page = max(1, int(request.query_params.get("page") or 1))
        limit = 50
        result = index.list_events(
            case_id,
            q=q or None,
            user=user_filter or None,
            source=source or None,
            action=action or None,
            evidence_id=evidence_id or None,
            line=line,
            limit=limit,
            offset=(page - 1) * limit,
        )
        filter_values = index.event_filter_values(case_id)
        evidence = index.list_evidence(case_id)

        def page_url(new_page: int) -> str:
            params = {}
            if q:
                params["q"] = q
            if user_filter:
                params["user"] = user_filter
            if source:
                params["source"] = source
            if action:
                params["action"] = action
            if evidence_id:
                params["evidence"] = evidence_id
            if line is not None:
                params["line"] = str(line)
            if new_page > 1:
                params["page"] = str(new_page)
            return f"/cases/{case_id}/events" + ("?" + urlencode(params) if params else "")

        total_pages = max(1, math.ceil(result["total"] / limit))
        return render(
            request,
            "events.html",
            case=case,
            result=result,
            filters={
                "q": q,
                "user": user_filter,
                "source": source,
                "action": action,
                "evidence": evidence_id,
                "line": line,
            },
            filter_values=filter_values,
            evidence=evidence,
            page=page,
            total_pages=total_pages,
            prev_url=page_url(page - 1) if page > 1 else None,
            next_url=page_url(page + 1) if page < total_pages else None,
        )

    # ---------- findings ----------
    @app.get("/cases/{case_id}/findings")
    async def findings_page(request: Request, case_id: str):
        case = load_case(case_id)
        severity = request.query_params.get("severity") or ""
        status = request.query_params.get("status") or ""
        if severity not in SEVERITY_LABELS:
            severity = ""
        if status not in TRIAGE_STATUSES:
            status = ""
        all_findings = index.list_findings(case_id)
        counts_by_sev = {s: 0 for s in SEV_ORDER}
        counts_by_status = {s: 0 for s in TRIAGE_STATUSES}
        for finding in all_findings:
            counts_by_sev[finding["severity"]] = counts_by_sev.get(finding["severity"], 0) + 1
            counts_by_status[finding["status"]] = counts_by_status.get(finding["status"], 0) + 1
        findings = index.list_findings(case_id, severity=severity or None, status=status or None)
        return render(
            request,
            "findings.html",
            case=case,
            findings=findings,
            severity=severity,
            status_filter=status,
            counts_by_sev=counts_by_sev,
            counts_by_status=counts_by_status,
            total_all=len(all_findings),
        )

    @app.get("/cases/{case_id}/findings/{finding_id}")
    async def finding_detail(request: Request, case_id: str, finding_id: str):
        case = load_case(case_id)
        try:
            finding = index.get_finding(case_id, finding_id)
        except NotFoundError as exc:
            raise HTTPException(status_code=404, detail="Hallazgo no encontrado") from exc
        evidence = {ev["evidence_id"]: ev for ev in index.list_evidence(case_id)}
        for event in finding["events"]:
            event["evidence_filename"] = (evidence.get(event["evidence_id"]) or {}).get("filename", "")
        return render(
            request,
            "finding_detail.html",
            case=case,
            finding=finding,
            can_edit=request.state.user["role"] in ("admin", "analyst"),
        )

    @app.post("/cases/{case_id}/findings/{finding_id}/triage")
    async def finding_triage(request: Request, case_id: str, finding_id: str):
        user = require_role(request, "admin", "analyst")
        load_case(case_id)
        form = await request.form()
        status = str(form.get("status") or "")
        try:
            result = index.set_triage(case_id, user["username"], finding_id, status)
        except MinisocError as exc:
            return _redirect_with_message(f"/cases/{case_id}/findings/{finding_id}", err=str(exc))
        return _redirect_with_message(
            f"/cases/{case_id}/findings/{finding_id}",
            ok=f"Triage actualizado a «{result['label']}» (ledger #{result['ledger_seq']})",
        )

    @app.post("/cases/{case_id}/findings/{finding_id}/notes")
    async def finding_note(request: Request, case_id: str, finding_id: str):
        user = require_role(request, "admin", "analyst")
        load_case(case_id)
        form = await request.form()
        body = str(form.get("body") or "")
        try:
            note = index.record_note(case_id, user["username"], body, finding_id=finding_id)
        except MinisocError as exc:
            return _redirect_with_message(f"/cases/{case_id}/findings/{finding_id}", err=str(exc))
        return _redirect_with_message(
            f"/cases/{case_id}/findings/{finding_id}#notas",
            ok=f"Nota registrada en el ledger (#{note['seq']})",
        )

    # ---------- AI copilot ----------
    @app.get("/cases/{case_id}/ai")
    async def ai_page(request: Request, case_id: str):
        case = load_case(case_id)
        runs = [enrich_ai_record(case_id, r) if r.get("ok") else r for r in store.read_ai_runs(case_id, limit=12)]
        return render(
            request,
            "ai.html",
            case=case,
            ai=get_ai_status(),
            runs=runs,
            can_edit=request.state.user["role"] in ("admin", "analyst"),
            ai_record=None,
            ai_error=None,
        )

    @app.post("/cases/{case_id}/ai/{kind}")
    async def ai_run(request: Request, case_id: str, kind: str):
        user = require_role(request, "admin", "analyst")
        case = load_case(case_id)
        kind_map = {"summary": "summary", "ask": "ask", "next": "next_steps"}
        if kind not in kind_map:
            raise HTTPException(status_code=404, detail="Tarea de IA no encontrada")
        task_kind = kind_map[kind]
        form = await request.form()
        question = str(form.get("question") or "").strip()
        provider = ctx.ai_provider_factory() if ctx.ai_provider_factory else None
        record = None
        error = None
        try:
            record = run_ai_task(
                settings,
                index,
                store,
                case_id,
                task_kind,
                user["username"],
                question=question if task_kind == "ask" else None,
                provider=provider,
            )
            record = enrich_ai_record(case_id, record)
        except AIServiceError as exc:
            error = str(exc)
        if request.headers.get("hx-request"):
            return render(
                request,
                "_ai_result.html",
                case=case,
                ai_record=record,
                ai_error=error,
                can_edit=True,
                standalone=True,
            )
        runs = [enrich_ai_record(case_id, r) if r.get("ok") else r for r in store.read_ai_runs(case_id, limit=12)]
        return render(
            request,
            "ai.html",
            case=case,
            ai=get_ai_status(),
            runs=runs,
            can_edit=True,
            ai_record=record,
            ai_error=error,
        )

    # ---------- reports ----------
    @app.get("/cases/{case_id}/reports")
    async def reports_page(request: Request, case_id: str):
        case = load_case(case_id)
        core = build_report_core(settings, index, store, case_id, generated_by=request.state.user["username"])
        entries = store.read_ledger(case_id)
        exports = [
            {**e["payload"], "actor": e["actor"], "ts": e["ts"], "seq": e["seq"]}
            for e in reversed(entries)
            if e.get("action") == "REPORT_EXPORTED"
        ][:8]
        return render(
            request,
            "report.html",
            case=case,
            core=core,
            digest=report_digest(core),
            exports=exports,
            can_edit=request.state.user["role"] in ("admin", "analyst"),
        )

    @app.post("/cases/{case_id}/reports/export")
    async def report_export(request: Request, case_id: str):
        user = require_role(request, "admin", "analyst")
        load_case(case_id)
        form = await request.form()
        fmt = str(form.get("format") or "json")
        try:
            exported = export_report(settings, index, store, case_id, fmt, user["username"])
        except MinisocError as exc:
            return _redirect_with_message(f"/cases/{case_id}/reports", err=str(exc))
        media = {
            "json": "application/json",
            "md": "text/markdown; charset=utf-8",
            "html": "text/html; charset=utf-8",
        }[exported["format"]]
        return FileResponse(
            exported["path"],
            media_type=media,
            filename=exported["filename"],
            headers={"X-Report-SHA256": exported["sha256"], "X-Ledger-Seq": str(exported["ledger_seq"])},
        )

    return app
