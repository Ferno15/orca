import gzip
import re
import shutil
from pathlib import Path

import pytest
from tests.web_client import secure_client

from src.db.database import Database
from src.enrichment.epss import enrich_epss
from src.enrichment.exploitdb import enrich_exploits
from src.enrichment.kev import enrich_kev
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


def _service_id(db, host_id, port_number):
    # Id del servicio del host en el puerto indicado
    for port in db.get_ports(host_id):
        if port["number"] == port_number:
            return db.get_services(port["id"])[0]["id"]
    raise AssertionError(f"No hay servicio en el puerto {port_number}")


@pytest.fixture
def setup(tmp_path):
    # Escaneo procesado con process_scan_xml y las tres fuentes de prueba. Como las CVE
    # del XML no están en las fuentes de prueba, se añaden dos findings con CVE que sí
    # lo están (CVE-2016-6210 en el 22 y CVE-2021-40438 en el 80) y se vuelve a enriquecer.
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
        scan_id = process_scan_xml(db, project_id, VULNERS_XML, "completo",
                                   data_dir=data_dir)["scan_id"]
        host_id = db.get_hosts(scan_id)[0]["id"]
        openssh = db.add_finding(host_id, service_id=_service_id(db, host_id, 22),
                                 title="CVE-2016-6210", severity="medium",
                                 source="nmap-vulners", cve_id="CVE-2016-6210", cvss=5.9)
        apache = db.add_finding(host_id, service_id=_service_id(db, host_id, 80),
                                title="CVE-2021-40438", severity="critical",
                                source="nmap-vulners", cve_id="CVE-2021-40438", cvss=9.0)
        enrich_exploits(db, scan_id, data_dir / "files_exploits.csv")
        enrich_kev(db, scan_id, data_dir / "kev.json")
        enrich_epss(db, scan_id, data_dir / "epss.csv.gz")
    finally:
        db.close()

    return {
        "client": secure_client(app),
        "db_path": db_path,
        "project_id": project_id,
        "scan_id": scan_id,
        "openssh": openssh,
        "apache": apache,
    }


def _finding(setup, finding_id):
    # Fila del finding en la BD
    db = Database(setup["db_path"])
    try:
        return next(f for f in db.get_cve_findings(setup["scan_id"]) if f["id"] == finding_id)
    finally:
        db.close()


def _detail_url(setup, finding_id, project_id=None):
    return f"/projects/{project_id or setup['project_id']}/findings/{finding_id}"


def _review(setup, finding_id, status, notes):
    # POST del formulario de revisión del panel
    return setup["client"].post(_detail_url(setup, finding_id) + "/review",
                                data={"status": status, "notes": notes})


def test_panel_shows_exploits(setup):
    # El panel de CVE-2016-6210 muestra sus 2 exploits con enlace a Exploit-DB
    response = setup["client"].get(_detail_url(setup, setup["openssh"]))

    assert response.status_code == 200
    html = response.text
    assert "CVE-2016-6210" in html
    assert "OpenSSH 7.2p2 - Username Enumeration" in html
    assert "OpenSSHd 7.2p2 - Username Enumeration" in html
    assert 'href="https://www.exploit-db.com/exploits/40136"' in html
    assert 'href="https://www.exploit-db.com/exploits/40113"' in html
    assert "Sin exploits públicos" not in html


def test_panel_shows_kev_data(setup):
    # El panel de CVE-2021-40438 muestra los datos de KEV
    html = setup["client"].get(_detail_url(setup, setup["apache"])).text

    assert "Apache HTTP Server-Side Request Forgery (SSRF)" in html
    assert "2021-12-01" in html
    assert "usada en campañas de ransomware" in html
    assert "No está en el catálogo KEV" not in html


def test_finding_of_another_project_returns_404(setup):
    # Un finding que no es de un escaneo del proyecto de la URL da 404 (panel y revisión)
    db = Database(setup["db_path"])
    try:
        other_project = db.add_project("Otro", "scanme.nmap.org")
    finally:
        db.close()

    client = setup["client"]
    url = _detail_url(setup, setup["openssh"], project_id=other_project)
    assert client.get(url).status_code == 404
    assert client.post(url + "/review",
                       data={"status": "verificado", "notes": ""}).status_code == 404
    assert _finding(setup, setup["openssh"])["status"] == "pendiente"


def test_review_updates_status_and_notes(setup):
    # La revisión guarda estado y notas, muestra "Guardado" y lanza el evento de recarga
    response = _review(setup, setup["openssh"], "verificado", "Enumeración confirmada")

    assert response.status_code == 200
    assert "Guardado" in response.text
    assert response.headers["HX-Trigger"] == "ranking-refresh"
    finding = _finding(setup, setup["openssh"])
    assert finding["status"] == "verificado"
    assert finding["notes"] == "Enumeración confirmada"


def test_review_rejects_invalid_status(setup):
    # Un estado que no está en la lista -> 422 y la BD no cambia
    response = _review(setup, setup["openssh"], "resuelto", "")

    assert response.status_code == 422
    assert "Estado no válido" in response.text
    assert _finding(setup, setup["openssh"])["status"] == "pendiente"


def test_review_rejects_too_long_notes(setup):
    # Notas de 5.001 caracteres -> 422 con el error en el panel
    response = _review(setup, setup["openssh"], "verificado", "a" * 5001)

    assert response.status_code == 422
    assert "no pueden superar" in response.text
    finding = _finding(setup, setup["openssh"])
    assert finding["status"] == "pendiente"
    assert finding["notes"] is None


def test_review_empty_notes_saved_as_null(setup):
    # Notas vacías o solo con espacios se guardan como NULL (se pueden borrar)
    _review(setup, setup["openssh"], "verificado", "Nota provisional")
    assert _finding(setup, setup["openssh"])["notes"] == "Nota provisional"

    _review(setup, setup["openssh"], "verificado", "   ")

    assert _finding(setup, setup["openssh"])["notes"] is None


def test_notes_are_escaped_in_panel(setup):
    # Unas notas con HTML se muestran escapadas, nunca como etiqueta
    _review(setup, setup["openssh"], "pendiente", "<script>alert(1)</script>")

    html = setup["client"].get(_detail_url(setup, setup["openssh"])).text

    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "<script>alert(1)</script>" not in html


def test_false_positive_leaves_default_ranking(setup):
    # Tras marcarlo como falso_positivo, el finding no sale en el ranking por defecto
    _review(setup, setup["openssh"], "falso_positivo", "Parcheado por la distribución")

    url = f"/projects/{setup['project_id']}/scans/{setup['scan_id']}/ranking"
    html = setup["client"].get(url).text

    assert "CVE-2016-6210" not in re.findall(r'data-cve="([^"]+)"', html)
