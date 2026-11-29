import gzip
import shutil
import urllib.error
from pathlib import Path

import pytest
from tests.web_client import secure_client

from src.db.database import Database
from src.enrichment import sources
from src.pipeline import process_scan_xml
from src.web.app import create_app
from tests.ai_fakes import FakeAIClient

DATA_DIR = Path(__file__).resolve().parent / "data"
VULNERS_XML = DATA_DIR / "nmap_vulners_sample.xml"
HTMX = {"HX-Request": "true"}

# Texto real del CSV de EPSS (recortado); el .gz se genera en el test
EPSS_TEXT = (
    "#model_version:v2026.06.15,score_date:2026-11-22T12:03:04Z\n"
    "cve,epss,percentile\n"
    "CVE-2021-40438,0.99999,0.99997\n"
)


@pytest.fixture
def env(tmp_path):
    # App sobre una BD temporal con una carpeta de fuentes vacía
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    db_path = tmp_path / "orca.db"
    # Cliente de IA falso: la página de fuentes comprueba Ollama y no debe llamar al real
    app = create_app(db_path, data_dir=data_dir, scans_dir=tmp_path / "scans",
                     ai_client=FakeAIClient())
    return {"client": secure_client(app), "db_path": db_path, "data_dir": data_dir}


def _add_project(env, name="Laboratorio"):
    db = Database(env["db_path"])
    try:
        return db.add_project(name, "10.0.0.5")
    finally:
        db.close()


def test_update_unknown_source_returns_404(env):
    # Solo se aceptan claves de SOURCES
    assert env["client"].post("/sources/nvd/update").status_code == 404


def test_update_source_success_refreshes_card(env, monkeypatch):
    # Con una descarga falsa que deja el KEV de prueba, la tarjeta muestra los datos nuevos
    def fake_update(key, data_dir):
        assert key == "kev"
        shutil.copy(DATA_DIR / "kev_sample.json", Path(data_dir) / "kev.json")

    monkeypatch.setattr(sources, "update_source", fake_update)

    page = env["client"].get("/sources").text
    assert "Sin copia local" in page

    response = env["client"].post("/sources/kev/update", headers=HTMX)

    assert response.status_code == 200
    assert 'id="source-kev"' in response.text
    assert "KEV actualizada." in response.text
    assert "2026.11.20" in response.text


def test_update_source_error_keeps_previous_copy(env, monkeypatch):
    # Si la descarga falla (sin internet), mensaje legible y se conserva la copia anterior
    kev_path = env["data_dir"] / "kev.json"
    shutil.copy(DATA_DIR / "kev_sample.json", kev_path)
    previous = kev_path.read_bytes()

    def failing_update(key, data_dir):
        raise urllib.error.URLError("sin conexión de red")

    monkeypatch.setattr(sources, "update_source", failing_update)

    response = env["client"].post("/sources/kev/update", headers=HTMX)

    assert response.status_code == 200
    assert "No se ha podido actualizar KEV" in response.text
    assert "Se conserva la copia anterior" in response.text
    assert kev_path.read_bytes() == previous


def test_project_page_warns_about_missing_sources(env):
    # Con alguna fuente sin descargar, la pantalla de Proyecto muestra el aviso
    project_id = _add_project(env)

    html = env["client"].get(f"/projects/{project_id}").text

    assert "Fuentes desactualizadas" in html
    assert "KEV (no descargada)" in html
    assert 'href="/sources"' in html


def test_refresh_lists_cve_that_entered_kev(env):
    # Escaneo procesado sin kev.json; al añadirlo y refrescar, la CVE entra en KEV
    data_dir = env["data_dir"]
    shutil.copy(DATA_DIR / "exploitdb_sample.csv", data_dir / "files_exploits.csv")
    with gzip.open(data_dir / "epss.csv.gz", "wt", encoding="utf-8", newline="") as f:
        f.write(EPSS_TEXT)

    db = Database(env["db_path"])
    try:
        project_id = db.add_project("Laboratorio", "10.0.0.5")
        result = process_scan_xml(db, project_id, VULNERS_XML, "completo", data_dir=data_dir)
        scan_id = result["scan_id"]
        assert result["missing_sources"] == ["kev"]
        # CVE del catálogo KEV de prueba (las del XML de ejemplo no están en él)
        host_id = db.get_hosts(scan_id)[0]["id"]
        db.add_finding(host_id, title="CVE-2021-40438", severity="critical",
                       source="nmap-vulners", cve_id="CVE-2021-40438", cvss=9.0)
    finally:
        db.close()

    shutil.copy(DATA_DIR / "kev_sample.json", data_dir / "kev.json")

    response = env["client"].post(f"/projects/{project_id}/scans/{scan_id}/refresh",
                                  data={"tab": "summary"}, headers=HTMX)

    assert response.status_code == 200
    assert "Han entrado en KEV" in response.text
    assert "CVE-2021-40438" in response.text
    assert "Sin cambios en la inteligencia" not in response.text


def test_refresh_scan_of_another_project_returns_404(env):
    # Un escaneo que no es del proyecto de la URL -> 404
    db = Database(env["db_path"])
    try:
        project_id = db.add_project("Laboratorio", "10.0.0.5")
        scan_id = db.add_scan(project_id, "completo")
        other_project = db.add_project("Otro", "scanme.nmap.org")
    finally:
        db.close()

    response = env["client"].post(f"/projects/{other_project}/scans/{scan_id}/refresh",
                                  data={"tab": "summary"})

    assert response.status_code == 404


def test_shutdown_without_server_returns_page(env):
    # Sin servidor de uvicorn (tests), solo devuelve la página de despedida
    response = env["client"].post("/shutdown")

    assert response.status_code == 200
    assert "ORCA se ha cerrado" in response.text
    assert "Ya puedes cerrar esta pestaña" in response.text


def test_health(env):
    # /health identifica a ORCA para el control de una sola instancia
    response = env["client"].get("/health")

    assert response.status_code == 200
    assert response.json() == {"app": "orca"}
