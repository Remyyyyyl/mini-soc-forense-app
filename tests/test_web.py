from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from minisoc.auth import AuthDB
from minisoc.web.app import create_app

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "logs"


class FakeProvider:
    def __init__(self, payload: dict):
        self.payload = payload
        self.model = "fake-model"
        self.base_url = "http://fake"

    def chat(self, messages, temperature=0.1, max_tokens=900):
        return json.dumps(self.payload)


@pytest.fixture
def app_client(settings):
    auth = AuthDB(settings)
    auth.create_user("admin", "password-admin", "admin")
    auth.create_user("analyst", "password-analyst", "analyst")
    auth.create_user("viewer", "password-viewer", "viewer")
    claims = {
        "summary": {
            "summary": "Resumen de prueba.",
            "highlights": [
                {
                    "claim": "Cadena detectada",
                    "citations": ["finding:invalido"],
                }
            ],
            "uncertainties": ["Revisar"],
        },
        "ask": {
            "answer": "Respuesta de prueba.",
            "citations": [],
            "insufficient_evidence": True,
            "follow_up": [],
        },
        "next_steps": {"steps": [{"action": "Revisar logs", "rationale": "x", "citations": []}]},
    }

    class Router:
        model = "fake-model"
        base_url = "http://fake"

        def chat(self, messages, temperature=0.1, max_tokens=900):
            content = messages[0]["content"]
            if "resumen ejecutivo" in content:
                return json.dumps(claims["summary"])
            if "Pregunta del analista" in messages[1]["content"]:
                return json.dumps(claims["ask"])
            return json.dumps(claims["next_steps"])

    app = create_app(settings, ai_provider_factory=lambda: Router())
    client = TestClient(app)
    return {"client": client, "settings": settings, "auth": auth}


def login(client: TestClient, username: str, password: str):
    return client.post(
        "/login",
        data={"username": username, "password": password, "next": "/cases"},
        follow_redirects=False,
    )


def create_demo_case(client: TestClient) -> str:
    r = client.post("/cases", data={"title": "Incidente web01", "description": "Demo"}, follow_redirects=False)
    assert r.status_code == 303
    cid = re.search(r"/cases/(case-[a-f0-9]+)", r.headers["location"]).group(1)
    for name in ("auth.log", "sudo.log", "audit.log", "journald.jsonl", "syslog.log"):
        with open(FIXTURES / name, "rb") as fh:
            resp = client.post(
                f"/cases/{cid}/evidence",
                files={"file": (name, fh, "text/plain")},
                data={"source_kind": "auto", "notes": "fixture"},
                follow_redirects=False,
            )
            assert resp.status_code == 303
    return cid


def test_auth_redirect_and_login(app_client):
    client = app_client["client"]
    r = client.get("/cases", follow_redirects=False)
    assert r.status_code == 303
    assert r.headers["location"].startswith("/login")
    r = client.get("/login")
    assert r.status_code == 200
    assert "Entrar al expediente" in r.text

    bad = client.post("/login", data={"username": "admin", "password": "mala", "next": "/cases"})
    assert bad.status_code == 401
    assert "incorrectos" in bad.text

    ok = login(client, "admin", "password-admin")
    assert ok.status_code == 303
    assert "minisoc_session" in ok.headers.get("set-cookie", "")
    r = client.get("/cases")
    assert r.status_code == 200
    assert "Incidente web01" not in r.text  # aún no hay casos
    assert "No hay casos todavía" in r.text
    assert "X-Content-Type-Options" in r.headers
    assert "Content-Security-Policy" in r.headers


def test_e2e_web_flow(app_client):
    client = app_client["client"]
    login(client, "analyst", "password-analyst")
    cid = create_demo_case(client)

    r = client.get(f"/cases/{cid}")
    assert r.status_code == 200
    assert "Perfil estratigráfico del caso" in r.text
    assert "Integridad verificada" in r.text
    assert "Secuencia compatible con exfiltración" in r.text
    assert "<svg class=\"strata-svg\"" in r.text

    r = client.get(f"/cases/{cid}/evidence")
    assert r.status_code == 200
    assert "auth.log" in r.text and "journald.jsonl" in r.text

    r = client.get(f"/cases/{cid}/events?q=handoff")
    assert r.status_code == 200
    assert "handoff" in r.text
    r = client.get(f"/cases/{cid}/events?user=bob")
    assert r.status_code == 200
    assert "bob" in r.text
    r = client.get(f"/cases/{cid}/events?q=zzzznoexiste")
    assert r.status_code == 200
    assert "Sin resultados" in r.text

    r = client.get(f"/cases/{cid}/findings?severity=critical")
    assert r.status_code == 200
    assert "Secuencia compatible con exfiltración" in r.text
    html = client.get(f"/cases/{cid}/findings").text
    fid = re.search(r"/findings/(f-[a-f0-9]+)", html).group(1)

    r = client.get(f"/cases/{cid}/findings/{fid}")
    assert r.status_code == 200
    assert "Evidencia que lo sustenta" in r.text
    assert "sha256 línea" in r.text

    r = client.post(f"/cases/{cid}/findings/{fid}/triage", data={"status": "confirmed"}, follow_redirects=False)
    assert r.status_code == 303
    r = client.get(f"/cases/{cid}/findings/{fid}")
    assert "Confirmado" in r.text

    r = client.post(
        f"/cases/{cid}/findings/{fid}/notes",
        data={"body": "Nota con <script>alert(1)</script>"},
        follow_redirects=False,
    )
    assert r.status_code == 303
    assert "#notas?ok=" not in r.headers["location"]
    r = client.get(f"/cases/{cid}/findings/{fid}")
    assert "Nota con &lt;script&gt;alert(1)&lt;/script&gt;" in r.text
    assert "<script>alert(1)</script>" not in r.text

    r = client.get(f"/cases/{cid}/reports")
    assert r.status_code == 200
    assert "SHA-256 del contenido del informe" in r.text
    for fmt in ("json", "md", "html"):
        resp = client.post(f"/cases/{cid}/reports/export", data={"format": fmt})
        assert resp.status_code == 200
        assert resp.headers.get("x-report-sha256")
        assert resp.headers.get("content-disposition", "").startswith("attachment;")
    data = client.post(f"/cases/{cid}/reports/export", data={"format": "json"}).json()
    assert data["case"]["id"] == cid

    r = client.post(f"/cases/{cid}/verify", data={"next": f"/cases/{cid}"}, follow_redirects=False)
    assert r.status_code == 303
    assert "Integridad+verificada" in r.headers["location"] or "Integridad%20verificada" in r.headers["location"]

    # Evidencia manipulada -> la UI lo muestra como fallo
    settings = app_client["settings"]
    blob_dir = settings.cases_dir / cid / "evidence" / "blobs"
    blob = next(p for p in blob_dir.iterdir() if not p.name.startswith("."))
    blob.chmod(0o644)
    blob.write_bytes(b"manipulado")
    r = client.get(f"/cases/{cid}")
    assert "FALLIDA" in r.text


def test_ai_web_partial_and_citations(app_client):
    client = app_client["client"]
    login(client, "analyst", "password-analyst")
    cid = create_demo_case(client)
    r = client.get(f"/cases/{cid}/ai")
    assert r.status_code == 200
    assert "Copiloto IA local" in r.text
    r = client.post(
        f"/cases/{cid}/ai/summary",
        headers={"HX-Request": "true"},
        data={},
    )
    assert r.status_code == 200
    assert "Borrador IA" in r.text
    assert "Sin cita válida" in r.text
    assert "finding:invalido" in r.text
    r = client.post(
        f"/cases/{cid}/ai/ask",
        headers={"HX-Request": "true"},
        data={"question": "¿Qué pasó?"},
    )
    assert r.status_code == 200
    assert "Respuesta de prueba" in r.text
    assert "evidencia recuperada no alcanza" in r.text
    r = client.get(f"/cases/{cid}/ai")
    assert "Ejecuciones recientes" in r.text
    assert "Pregunta" in r.text


def test_role_permissions(app_client):
    client = app_client["client"]
    login(client, "viewer", "password-viewer")
    r = client.post("/cases", data={"title": "No permitido"}, follow_redirects=False)
    assert r.status_code == 403
    assert "Acceso restringido" in r.text
    # El viewer puede ver casos existentes
    client2 = app_client["client"]
    # reutilizar otra sesión
    admin_client = TestClient(client2.app)
    login(admin_client, "admin", "password-admin")
    cid = create_demo_case(admin_client)
    r = client.get(f"/cases/{cid}")
    assert r.status_code == 200
    assert "Verificar integridad" not in r.text
    r = client.get(f"/cases/{cid}/evidence")
    assert "Ingerir evidencia" in r.text
    assert r.status_code == 200


def test_logout_and_unknown_route(app_client):
    client = app_client["client"]
    login(client, "admin", "password-admin")
    r = client.get("/cases/case-00000000")
    assert r.status_code == 404
    assert "No encontrado" in r.text
    r = client.post("/logout", follow_redirects=False)
    assert r.status_code == 303
    assert r.headers["location"].startswith("/login")
    r = client.get("/cases", follow_redirects=False)
    assert r.status_code == 303
