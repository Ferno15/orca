"""Web: "Análisis del objetivo (IA)" en la pestaña Resumen del escaneo."""

import json

import httpx
import pytest
from tests.web_client import secure_client

from src.ai.ollama import OllamaClient, OllamaTimeoutError
from src.db.database import Database
from src.web.app import create_app
from tests.ai_fakes import FakeAIClient

HTMX = {"HX-Request": "true"}
OLLAMA_URL = "http://ollama.test:11434"

VALID_JSON = json.dumps({
    "por_donde_empezar": "Empezar por CVE-2016-6210: exploit remoto y EPSS muy alta.",
    "verificacion": ["CVE-2016-6210: comparar la versión del banner con la afectada."],
    "encadenamientos": ["Enumerar usuarios con CVE-2016-6210 y reutilizarlos"],
    "escalada": ["Versión antigua del sistema (a investigar)"],
})


def _analysis(**fields):
    # JSON de 4 campos con los que no se indiquen vacíos
    data = {"por_donde_empezar": "", "verificacion": [], "encadenamientos": [],
            "escalada": []}
    data.update(fields)
    return json.dumps(data)


def _refusing_client():
    # Cliente de Ollama real con un transporte que simula "conexión rechazada"
    def refuse(request):
        raise httpx.ConnectError("[Errno 111] Connection refused", request=request)

    return OllamaClient(OLLAMA_URL, "llama3.2:3b", 120,
                        transport=httpx.MockTransport(refuse))


@pytest.fixture
def make_env(tmp_path):
    # Crea la app con el cliente de IA indicado y un escaneo con una CVE con exploit
    def make(ai_client, with_cve=True):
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
            if with_cve:
                finding_id = db.add_finding(
                    host_id, service_id=service_id, title="CVE-2016-6210",
                    description="Enumeración de usuarios en OpenSSH", severity="medium",
                    cve_id="CVE-2016-6210", cvss=5.9)
                db.update_finding_epss(finding_id, 0.89814, 0.99)
                db.add_exploit(finding_id, 40136, title="Username Enumeration",
                               type="remote", verified=1)
        finally:
            db.close()
        base = f"/projects/{project_id}/scans/{scan_id}"
        return {
            "client": secure_client(app),
            "db_path": db_path,
            "project_id": project_id,
            "scan_id": scan_id,
            "summary_url": base + "/summary",
            "ai_url": base + "/ai-analysis",
        }

    return make


def _scan_suggestion_count(env):
    db = Database(env["db_path"])
    try:
        return db.conn.execute(
            "SELECT COUNT(*) FROM ai_suggestion WHERE kind = 'scan'").fetchone()[0]
    finally:
        db.close()


def test_summary_shows_vectors_without_analysis(make_env):
    env = make_env(FakeAIClient(timeout=30))

    html = env["client"].get(env["summary_url"], headers=HTMX).text

    assert "Análisis del objetivo (IA)" in html
    assert 'id="ai-scan-analysis"' in html
    # Vectores (datos de ORCA, sin IA)
    assert "CVE-2016-6210" in html
    assert "10.0.0.5:22/tcp, producto OpenSSH, versión 7.2p2" in html
    assert "Enumeración de usuarios en OpenSSH" in html
    assert "89.8 %</strong> (muy alta)" in html
    assert "EDB-ID 40136" in html
    # Sin análisis todavía: ni bloques de IA ni "Regenerar"
    assert "<h4>Encadenamientos</h4>" not in html
    assert "Generar análisis" in html
    assert f'hx-post="{env["ai_url"]}"' in html
    # Tiempo de HTMX: SCAN_TIMEOUT (180 s) + margen de 15 s, no el del cliente
    assert '"timeout": 195000' in html
    assert "puede contener errores, verifícalo." in html


def test_summary_without_cves_has_no_button(make_env):
    env = make_env(FakeAIClient(), with_cve=False)

    html = env["client"].get(env["summary_url"], headers=HTMX).text

    assert "no tiene vulnerabilidades con CVE que analizar" in html
    assert "Generar análisis" not in html


def test_project_page_summary_also_shows_section(make_env):
    env = make_env(FakeAIClient())

    assert "Análisis del objetivo (IA)" in env["client"].get(
        f"/projects/{env['project_id']}").text


def test_other_tabs_do_not_show_section(make_env):
    env = make_env(FakeAIClient())
    url = env["summary_url"].replace("/summary", "/ranking")

    assert "Análisis del objetivo (IA)" not in env["client"].get(url, headers=HTMX).text


def test_generate_and_show_analysis(make_env):
    fake = FakeAIClient(responses=[VALID_JSON])
    env = make_env(fake)

    response = env["client"].post(env["ai_url"], headers=HTMX)

    assert response.status_code == 200
    assert 'id="ai-scan-analysis"' in response.text
    assert "CVE-2016-6210" in response.text
    # Los cuatro bloques, en orden
    html = response.text
    titles = ["<h4>Por dónde empezar</h4>", "<h4>Qué verificar</h4>",
              "<h4>Encadenamientos</h4>", "<h4>Hipótesis de escalada (a investigar)</h4>"]
    positions = [html.index(title) for title in titles]
    assert positions == sorted(positions)
    assert "Empezar por CVE-2016-6210: exploit remoto y EPSS muy alta." in html
    assert "CVE-2016-6210: comparar la versión del banner con la afectada." in html
    assert "Enumerar usuarios con CVE-2016-6210 y reutilizarlos" in html
    assert "Versión antigua del sistema (a investigar)" in html
    assert "Regenerar" in response.text
    assert "Modelo modelo-falso" in response.text
    assert fake.calls[0]["response_format"] == "json"
    assert _scan_suggestion_count(env) == 1
    # Al volver a cargar Resumen se ve el análisis guardado
    assert "Enumerar usuarios" in env["client"].get(env["summary_url"], headers=HTMX).text


def test_regenerate_shows_latest(make_env):
    first = _analysis(encadenamientos=["Primer análisis"])
    second = _analysis(encadenamientos=["Segundo análisis"])
    env = make_env(FakeAIClient(responses=[first, second]))

    env["client"].post(env["ai_url"], headers=HTMX)
    response = env["client"].post(env["ai_url"], headers=HTMX)

    assert "Segundo análisis" in response.text
    assert "Primer análisis" not in response.text
    # Los bloques vacíos se omiten
    assert "<h4>Encadenamientos</h4>" in response.text
    for title in ("Por dónde empezar", "Qué verificar", "Hipótesis de escalada"):
        assert f"<h4>{title}" not in response.text
    assert _scan_suggestion_count(env) == 2


def test_all_blocks_empty_shows_notice(make_env):
    env = make_env(FakeAIClient(responses=[_analysis()]))

    response = env["client"].post(env["ai_url"], headers=HTMX)

    assert "<h4>" not in response.text
    assert "no ha encontrado base en los datos" in response.text


def test_invalid_json_shows_reason_and_keeps_vectors(make_env):
    env = make_env(FakeAIClient(responses=["esto no es JSON"]))

    response = env["client"].post(env["ai_url"], headers=HTMX)

    assert response.status_code == 200
    assert "La IA no ha devuelto un JSON válido" in response.text
    assert "CVE-2016-6210" in response.text
    assert "Generar análisis" in response.text
    assert _scan_suggestion_count(env) == 0


@pytest.mark.parametrize("old_content", [
    "Texto libre antiguo",
    json.dumps({"encadenamientos": ["Antiguo de dos campos"], "escalada": []}),
])
def test_old_format_analysis_asks_to_regenerate(make_env, old_content):
    env = make_env(FakeAIClient())
    db = Database(env["db_path"])
    try:
        db.add_ai_suggestion("scan", "m", old_content, scan_id=env["scan_id"])
    finally:
        db.close()

    html = env["client"].get(env["summary_url"], headers=HTMX).text

    assert "no tiene el formato actual" in html
    assert "antiguo" not in html.lower()
    assert "CVE-2016-6210" in html


def test_analysis_is_escaped(make_env):
    payload = _analysis(por_donde_empezar="<script>alert(1)</script>")
    env = make_env(FakeAIClient(responses=[payload]))

    response = env["client"].post(env["ai_url"], headers=HTMX)

    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in response.text
    assert "<script>alert(1)</script>" not in response.text


def test_scan_of_another_project_returns_404(make_env):
    fake = FakeAIClient(responses=[VALID_JSON])
    env = make_env(fake)
    db = Database(env["db_path"])
    try:
        other_project = db.add_project("Otro", "scanme.nmap.org")
    finally:
        db.close()

    response = env["client"].post(
        f"/projects/{other_project}/scans/{env['scan_id']}/ai-analysis")

    assert response.status_code == 404
    assert fake.calls == []
    assert _scan_suggestion_count(env) == 0


def test_unknown_scan_returns_404(make_env):
    env = make_env(FakeAIClient())

    response = env["client"].post(f"/projects/{env['project_id']}/scans/999/ai-analysis")

    assert response.status_code == 404


def test_ollama_down_shows_reason_without_500(make_env):
    env = make_env(_refusing_client())

    response = env["client"].post(env["ai_url"], headers=HTMX)

    assert response.status_code == 200
    assert f"Ollama no responde en {OLLAMA_URL}" in response.text
    assert "CVE-2016-6210" in response.text
    assert _scan_suggestion_count(env) == 0
    assert env["client"].get(env["summary_url"], headers=HTMX).status_code == 200


def test_ollama_timeout_shows_reason(make_env):
    env = make_env(FakeAIClient(error=OllamaTimeoutError(
        "Ollama ha tardado más de 180 s en responder.")))

    response = env["client"].post(env["ai_url"], headers=HTMX)

    assert response.status_code == 200
    assert "ha tardado más de 180 s" in response.text
