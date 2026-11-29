import httpx
import pytest
from tests.web_client import secure_client

from src.ai.ollama import OllamaClient, OllamaTimeoutError
from src.db.database import Database
from src.web.app import create_app
from tests.ai_fakes import FakeAIClient

HTMX = {"HX-Request": "true"}
OLLAMA_URL = "http://ollama.test:11434"


def _refusing_client():
    # Cliente de Ollama real con un transporte que simula "conexión rechazada"
    def refuse(request):
        raise httpx.ConnectError("[Errno 111] Connection refused", request=request)

    return OllamaClient(OLLAMA_URL, "llama3.2:3b", 120,
                        transport=httpx.MockTransport(refuse))


@pytest.fixture
def make_env(tmp_path):
    # Crea la app con el cliente de IA indicado y una BD con un finding con CVE
    def make(ai_client):
        data_dir = tmp_path / "data"
        data_dir.mkdir(exist_ok=True)
        db_path = tmp_path / "orca.db"
        app = create_app(db_path, data_dir=data_dir, scans_dir=tmp_path / "scans",
                         ai_client=ai_client)
        db = Database(db_path)
        try:
            project_id = db.add_project("Laboratorio", "10.0.0.5")
            scan_id = db.add_scan(project_id, "completo")
            host_id = db.add_host(scan_id, "10.0.0.5")
            port_id = db.add_port(host_id, 22, "tcp", "open")
            service_id = db.add_service(port_id, "ssh", "OpenSSH", "7.2p2")
            finding_id = db.add_finding(host_id, service_id=service_id,
                                        title="CVE-2016-6210", severity="medium",
                                        cve_id="CVE-2016-6210", cvss=5.9)
        finally:
            db.close()
        return {
            "client": secure_client(app),
            "db_path": db_path,
            "project_id": project_id,
            "finding_id": finding_id,
            "detail_url": f"/projects/{project_id}/findings/{finding_id}",
        }

    return make


def _suggestion_count(env):
    db = Database(env["db_path"])
    try:
        return db.conn.execute("SELECT COUNT(*) FROM ai_suggestion").fetchone()[0]
    finally:
        db.close()


def test_panel_without_suggestion_shows_button_and_warning(make_env):
    env = make_env(FakeAIClient(timeout=30))

    html = env["client"].get(env["detail_url"]).text

    assert "Sugerencia de la IA" in html
    assert "Sugerir verificación" in html
    assert "Regenerar" not in html
    assert ("Sugerencia generada por IA local (modelo-falso): puede contener errores, "
            "verifícala.") in html
    assert "Generando sugerencia… (puede tardar hasta un minuto)" in html
    assert 'hx-disabled-elt="this"' in html
    # Tiempo de HTMX coherente con el del servidor (30 s + margen de 15 s)
    assert '"timeout": 45000' in html


def test_generate_suggestion_success(make_env):
    fake = FakeAIClient(responses=["1. ¿Falso positivo?: no se sabe\n2. Cómo confirmarla: banner"])
    env = make_env(fake)

    response = env["client"].post(env["detail_url"] + "/ai-suggestion", headers=HTMX)

    assert response.status_code == 200
    assert 'id="ai-suggestion"' in response.text
    assert "1. ¿Falso positivo?: no se sabe\n2. Cómo confirmarla: banner" in response.text
    assert "Regenerar" in response.text
    assert "Modelo modelo-falso" in response.text
    assert len(fake.calls) == 1
    assert _suggestion_count(env) == 1
    # Al volver a abrir el panel se ve la sugerencia guardada
    assert "no se sabe" in env["client"].get(env["detail_url"]).text


def test_regenerate_shows_latest(make_env):
    env = make_env(FakeAIClient(responses=["Primera sugerencia", "Segunda sugerencia"]))
    url = env["detail_url"] + "/ai-suggestion"

    env["client"].post(url, headers=HTMX)
    response = env["client"].post(url, headers=HTMX)

    assert "Segunda sugerencia" in response.text
    assert "Primera sugerencia" not in response.text
    assert _suggestion_count(env) == 2


def test_ollama_down_shows_reason_without_500(make_env):
    # Con Ollama sin responder: 200 con el motivo concreto, nada guardado y el panel
    # sigue funcionando
    env = make_env(_refusing_client())

    response = env["client"].post(env["detail_url"] + "/ai-suggestion", headers=HTMX)

    assert response.status_code == 200
    assert f"Ollama no responde en {OLLAMA_URL}" in response.text
    assert "Sugerir verificación" in response.text
    assert _suggestion_count(env) == 0
    assert env["client"].get(env["detail_url"]).status_code == 200


def test_ollama_timeout_shows_reason(make_env):
    env = make_env(FakeAIClient(error=OllamaTimeoutError(
        "Ollama ha tardado más de 120 s en responder.")))

    response = env["client"].post(env["detail_url"] + "/ai-suggestion", headers=HTMX)

    assert response.status_code == 200
    assert "ha tardado más de 120 s" in response.text


def test_finding_of_another_project_returns_404(make_env):
    fake = FakeAIClient()
    env = make_env(fake)
    db = Database(env["db_path"])
    try:
        other_project = db.add_project("Otro", "scanme.nmap.org")
    finally:
        db.close()

    response = env["client"].post(
        f"/projects/{other_project}/findings/{env['finding_id']}/ai-suggestion")

    assert response.status_code == 404
    assert fake.calls == []
    assert _suggestion_count(env) == 0


def test_ai_response_is_escaped(make_env):
    # Un <script> en la respuesta de la IA sale escapado; los ** se quitan
    env = make_env(FakeAIClient(responses=["<script>alert(1)</script>\n**4. Prioridad**: alta"]))

    response = env["client"].post(env["detail_url"] + "/ai-suggestion", headers=HTMX)
    panel = env["client"].get(env["detail_url"]).text

    for html in (response.text, panel):
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
        assert "<script>alert(1)</script>" not in html
        assert "4. Prioridad: alta" in html
        assert "**" not in html


def test_sources_page_ai_available(make_env):
    env = make_env(FakeAIClient(model="llama3.2:3b"))

    html = env["client"].get("/sources").text

    assert "IA local (Ollama)" in html
    assert "Disponible" in html
    assert f"llama3.2:3b · {OLLAMA_URL}" in html
    assert "No disponible" not in html


def test_sources_page_ai_unavailable(make_env):
    env = make_env(_refusing_client())

    response = env["client"].get("/sources")

    assert response.status_code == 200
    assert "IA local (Ollama)" in response.text
    assert "No disponible" in response.text
    assert f"Ollama no responde en {OLLAMA_URL}" in response.text


def test_ollama_settings_from_environment(tmp_path, monkeypatch):
    # Sin cliente inyectado, URL, modelo y timeout salen de las variables de entorno
    monkeypatch.setenv("ORCA_OLLAMA_URL", "http://10.0.0.9:11434/")
    monkeypatch.setenv("ORCA_OLLAMA_MODEL", "mistral:7b")
    monkeypatch.setenv("ORCA_OLLAMA_TIMEOUT", "45")

    client = create_app(tmp_path / "orca.db").state.ai_client

    assert client.url == "http://10.0.0.9:11434"
    assert client.model == "mistral:7b"
    assert client.timeout == 45


def test_ollama_default_settings(tmp_path, monkeypatch):
    # Sin variables (o con un timeout no válido), los valores por defecto
    monkeypatch.delenv("ORCA_OLLAMA_URL", raising=False)
    monkeypatch.delenv("ORCA_OLLAMA_MODEL", raising=False)
    monkeypatch.setenv("ORCA_OLLAMA_TIMEOUT", "mucho")

    client = create_app(tmp_path / "orca.db").state.ai_client

    assert client.url == "http://127.0.0.1:11434"
    assert client.model == "llama3.2:3b"
    assert client.timeout == 120
