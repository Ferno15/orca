import pytest
from tests.web_client import secure_client

from src.db.database import Database
from src.web.app import create_app


@pytest.fixture
def db_path(tmp_path):
    # Ruta de una base de datos temporal (create_app crea las tablas)
    return tmp_path / "orca.db"


@pytest.fixture
def client(db_path):
    # Cliente de pruebas sobre la aplicación con la base de datos temporal
    return secure_client(create_app(db_path))


def _project_names(db_path):
    # Nombres de los proyectos guardados en la base de datos
    db = Database(db_path)
    try:
        return [project["name"] for project in db.get_projects()]
    finally:
        db.close()


def test_projects_page_empty_state(client):
    # Sin proyectos se muestra el mensaje vacío con el botón de crear
    response = client.get("/")

    assert response.status_code == 200
    assert "Todavía no hay proyectos" in response.text
    assert "Nuevo proyecto" in response.text


def test_create_valid_project(client, db_path):
    # Un proyecto válido se crea y aparece en la página de Proyectos
    response = client.post("/projects", data={
        "name": "Auditoría Scanme",
        "target": "  scanme.nmap.org  ",
        "description": "Entorno de pruebas de Nmap",
    })
    assert response.status_code == 200

    assert _project_names(db_path) == ["Auditoría Scanme"]

    page = client.get("/").text
    assert "Auditoría Scanme" in page
    assert "scanme.nmap.org" in page
    assert "Entorno de pruebas de Nmap" in page
    assert "Sin escaneos todavía" in page
    assert "Todavía no hay proyectos" not in page


def test_create_project_with_nmap_option_is_rejected(client, db_path):
    # Un objetivo que empieza por "-" no crea nada y se muestra el error junto al campo
    response = client.post("/projects", data={
        "name": "Malicioso",
        "target": "-oN /tmp/x",
        "description": "",
    })

    assert response.status_code == 422
    assert "no puede empezar por" in response.text
    # Lo escrito no se pierde
    assert 'value="Malicioso"' in response.text
    assert _project_names(db_path) == []


def test_project_card_shows_cve_count_and_top_vector(client, db_path):
    # La tarjeta muestra el número de CVE del último escaneo y su vector principal
    db = Database(db_path)
    try:
        project_id = db.add_project("Laboratorio", "10.0.0.0/24")
        scan_id = db.add_scan(project_id, "completo")
        host_id = db.add_host(scan_id, "10.0.0.5")
        db.add_finding(host_id, title="CVE-2017-7494", severity="critical",
                       source="nmap-vulners", cve_id="CVE-2017-7494", cvss=9.8)
        db.add_finding(host_id, title="CVE-2016-6210", severity="medium",
                       source="nmap-vulners", cve_id="CVE-2016-6210", cvss=5.0)
        db.add_finding(host_id, title="Servicio HTTP sin cifrar", severity="info",
                       source="orca-rules")
    finally:
        db.close()

    page = client.get("/").text

    assert '<dd class="cve-count">2</dd>' in page
    assert "Vector principal" in page
    assert "CVE-2017-7494" in page
    assert "14.7" in page
