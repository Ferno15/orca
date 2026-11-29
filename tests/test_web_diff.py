import pytest
from tests.web_client import secure_client

from src.db.database import Database
from src.web.app import create_app

SUMMARY = "+1 puerto · −1 puerto · 1 servicio cambiado · +1 CVE · −2 CVE · +1 KEV"


def _make_scan(db, project_id, ports, scanned_ports="1-1000"):
    # Escaneo Nivel 2 hecho a mano: ports = [(puerto, producto, versión, [(cve_id, kev), ...])]
    scan_id = db.add_scan(project_id, "completo", scanned_ports=scanned_ports)
    host_id = db.add_host(scan_id, "10.0.0.5", status="up")
    for number, product, version, cves in ports:
        port_id = db.add_port(host_id, number, protocol="tcp", state="open")
        service_id = db.add_service(port_id, name="svc", product=product, version=version)
        for cve_id, kev in cves:
            finding_id = db.add_finding(host_id, service_id=service_id, title=cve_id,
                                        severity="high", source="nmap-vulners",
                                        cve_id=cve_id, cvss=7.5)
            db.update_finding_kev(finding_id, kev)
    return scan_id


@pytest.fixture
def setup(tmp_path):
    # Proyecto con dos escaneos con todo tipo de cambios, y otro proyecto con un escaneo
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    db_path = tmp_path / "orca.db"
    app = create_app(db_path, data_dir=data_dir, scans_dir=tmp_path / "scans")

    db = Database(db_path)
    try:
        project_id = db.add_project("Laboratorio", "10.0.0.5")
        old = _make_scan(db, project_id, [
            (21, "vsftpd", "2.3.4", [("CVE-2011-2523", 0)]),
            (22, "OpenSSH", "6.6.1p1", [("CVE-2023-38408", 0), ("CVE-2016-6210", 0)]),
            (80, "Apache httpd", "2.4.7", [("CVE-2017-7679", 0)]),
        ])
        new = _make_scan(db, project_id, [
            (22, "OpenSSH", "7.4", [("CVE-2023-38408", 1)]),
            (80, "Apache httpd", "2.4.7", [("CVE-2017-7679", 0)]),
            (443, "nginx", "1.18.0", [("CVE-2021-23017", 0)]),
        ])
        other_project = db.add_project("Otro", "10.0.0.6")
        other_scan = _make_scan(db, other_project, [])
    finally:
        db.close()

    return {"client": secure_client(app), "project_id": project_id, "old": old, "new": new,
            "other_scan": other_scan}


def _changes_url(setup, scan_id, compare=None):
    url = f"/projects/{setup['project_id']}/scans/{scan_id}/changes"
    return url if compare is None else f"{url}?compare={compare}"


def test_changes_tab_shows_sections(setup):
    # La pestaña Cambios muestra cada sección con sus datos
    response = setup["client"].get(_changes_url(setup, setup["new"]))

    assert response.status_code == 200
    html = response.text
    assert SUMMARY in html
    for section in ("Puertos nuevos", "Puertos que ya no responden", "Servicios que han cambiado",
                    "CVE nuevas", "CVE que ya no aparecen", "Nuevas en KEV"):
        assert section in html
    assert "CVE-2021-23017" in html
    assert "Puertos no comprobados" not in html


def test_compare_with_scan_of_another_project_returns_404(setup):
    # Comparar con un escaneo de otro proyecto -> 404
    response = setup["client"].get(_changes_url(setup, setup["new"], setup["other_scan"]))

    assert response.status_code == 404


def test_first_scan_has_nothing_to_compare(setup):
    # El primer escaneo del proyecto muestra el mensaje
    html = setup["client"].get(_changes_url(setup, setup["old"])).text

    assert "Es el primer escaneo del proyecto: no hay nada con lo que comparar." in html


def test_scan_list_shows_changes_summary(setup):
    # La lista de escaneos muestra el resumen de cambios ("—" en el primero)
    html = setup["client"].get(f"/projects/{setup['project_id']}").text

    assert f'<td class="scan-changes">{SUMMARY}</td>' in html
    assert '<td class="scan-changes">—</td>' in html
