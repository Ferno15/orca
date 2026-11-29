import gzip
import re
import shutil
from pathlib import Path

import pytest
from tests.web_client import secure_client

from src.analysis.ranking import rank_findings
from src.analysis.summary import summarize_services
from src.db.database import Database
from src.pipeline import process_scan_xml
from src.web.app import create_app

DATA_DIR = Path(__file__).resolve().parent / "data"
VULNERS_XML = DATA_DIR / "nmap_vulners_sample.xml"

# Texto real del CSV de EPSS (recortado); el .gz se genera en el test
EPSS_TEXT = (
    "#model_version:v2026.06.15,score_date:2026-11-22T12:03:04Z\n"
    "cve,epss,percentile\n"
    "CVE-2021-40438,0.99999,0.99997\n"
    "CVE-2018-15473,0.98675,0.99925\n"
    "CVE-2016-6210,0.89814,0.99795\n"
)


@pytest.fixture
def setup(tmp_path):
    # App sobre una BD temporal con un proyecto y un escaneo procesado con las tres fuentes
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    shutil.copy(DATA_DIR / "exploitdb_sample.csv", data_dir / "files_exploits.csv")
    shutil.copy(DATA_DIR / "kev_sample.json", data_dir / "kev.json")
    with gzip.open(data_dir / "epss.csv.gz", "wt", encoding="utf-8", newline="") as f:
        f.write(EPSS_TEXT)

    db_path = tmp_path / "orca.db"
    app = create_app(db_path, data_dir=data_dir, scans_dir=tmp_path / "scans")

    db = Database(db_path)
    try:
        project_id = db.add_project("Laboratorio", "10.0.0.5")
        result = process_scan_xml(db, project_id, VULNERS_XML, "completo", data_dir=data_dir)
    finally:
        db.close()

    return {
        "client": secure_client(app),
        "db_path": db_path,
        "project_id": project_id,
        "scan_id": result["scan_id"],
    }


def _open_db(setup):
    # Conexión a la BD temporal del test
    return Database(setup["db_path"])


def _url(setup, tab, project_id=None, scan_id=None):
    # Ruta de una pestaña del escaneo
    project_id = project_id or setup["project_id"]
    scan_id = scan_id or setup["scan_id"]
    return f"/projects/{project_id}/scans/{scan_id}/{tab}"


def _ranking_cves(html):
    # CVE de las filas del ranking, en el orden en que aparecen
    return re.findall(r'data-cve="([^"]+)"', html)


def test_summary_tab_shows_services_and_top_vector(setup):
    # Resumen: tarjetas de los puertos 22 y 80 con su vector principal
    db = _open_db(setup)
    try:
        services = summarize_services(db, setup["scan_id"])
    finally:
        db.close()

    html = setup["client"].get(_url(setup, "summary")).text

    assert "22/tcp · OpenSSH 6.6.1p1" in html
    assert "80/tcp · Apache httpd 2.4.7" in html
    assert "Vector principal" in html
    for service in services:
        assert service["top"]["cve_id"] in html


def test_ranking_tab_same_order_as_rank_findings(setup):
    # Ranking: las CVE salen en el mismo orden que rank_findings
    db = _open_db(setup)
    try:
        expected = [item["cve_id"] for item in rank_findings(db, setup["scan_id"])]
    finally:
        db.close()

    html = setup["client"].get(_url(setup, "ranking")).text

    assert _ranking_cves(html) == expected
    assert f"Mostrando {len(expected)} de {len(expected)} CVE" in html


def test_ranking_service_filter(setup):
    # El filtro de servicio deja solo las CVE de ese puerto (petición HTMX de los filtros)
    db = _open_db(setup)
    try:
        ranking = rank_findings(db, setup["scan_id"])
    finally:
        db.close()
    ssh_service = next(item["service_id"] for item in ranking if item["port"] == 22)
    ssh_cves = [item["cve_id"] for item in ranking if item["port"] == 22]

    response = setup["client"].get(
        _url(setup, "ranking"),
        params={"service": ssh_service},
        headers={"HX-Request": "true", "HX-Target": "ranking-results"},
    )

    assert _ranking_cves(response.text) == ssh_cves
    assert f"Mostrando {len(ssh_cves)} de {len(ranking)} CVE" in response.text


def test_ranking_dismissed_only_with_checkbox(setup):
    # Un falso positivo no sale por defecto y sí con "Mostrar descartados"
    db = _open_db(setup)
    try:
        finding = next(f for f in db.get_cve_findings(setup["scan_id"])
                       if f["cve_id"] == "CVE-2016-6515")
        db.set_finding_status(finding["id"], "falso_positivo")
    finally:
        db.close()

    default = setup["client"].get(_url(setup, "ranking")).text
    with_dismissed = setup["client"].get(_url(setup, "ranking"),
                                         params={"include_dismissed": "1"}).text

    assert "CVE-2016-6515" not in _ranking_cves(default)
    assert "CVE-2016-6515" in _ranking_cves(with_dismissed)


def test_rules_tab_shows_findings_without_cve(setup):
    # Reglas: aparece un finding sin CVE creado en el test
    db = _open_db(setup)
    try:
        host_id = db.get_hosts(setup["scan_id"])[0]["id"]
        db.add_finding(host_id, title="Regla de prueba", severity="low",
                       description="Descripción de la regla de prueba", source="orca-rules")
    finally:
        db.close()

    html = setup["client"].get(_url(setup, "rules")).text

    assert "Regla de prueba" in html
    assert "Descripción de la regla de prueba" in html
    assert "No hay hallazgos de reglas" not in html


def test_rules_tab_empty_message(setup):
    # Un escaneo sin findings de reglas muestra el mensaje
    db = _open_db(setup)
    try:
        scan_id = db.add_scan(setup["project_id"], "completo")
        host_id = db.add_host(scan_id, "10.0.0.5")
        db.add_finding(host_id, title="CVE-2023-38408", severity="critical",
                       source="nmap-vulners", cve_id="CVE-2023-38408", cvss=9.8)
    finally:
        db.close()

    html = setup["client"].get(_url(setup, "rules", scan_id=scan_id)).text

    assert "No hay hallazgos de reglas en este escaneo." in html


def test_scan_of_another_project_returns_404(setup):
    # Un escaneo que no es del proyecto de la URL da 404 en todas las pestañas
    db = _open_db(setup)
    try:
        other_project = db.add_project("Otro", "scanme.nmap.org")
    finally:
        db.close()

    for tab in ("summary", "ranking", "rules"):
        response = setup["client"].get(_url(setup, tab, project_id=other_project))
        assert response.status_code == 404


def test_missing_project_returns_html_404(setup):
    # Un proyecto inexistente devuelve la página 404 de ORCA en HTML
    response = setup["client"].get("/projects/999")

    assert response.status_code == 404
    assert response.headers["content-type"].startswith("text/html")
    assert "Volver a Proyectos" in response.text
    assert "Proyecto no encontrado" in response.text
