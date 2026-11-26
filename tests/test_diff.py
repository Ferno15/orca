import sqlite3
from pathlib import Path

import pytest

from src.analysis.diff import compare_scans, parse_port_ranges
from src.db.database import Database
from src.parsers.nmap import parse_nmap_xml

DATA_DIR = Path(__file__).resolve().parent / "data"


@pytest.fixture
def db():
    # Base de datos en memoria con las tablas ya creadas
    database = Database(":memory:")
    database.init_db()
    yield database
    database.close()


def _make_scan(db, project_id, scan_type, scanned_ports, ports, ip="10.0.0.5"):
    # Escaneo hecho a mano: ports = [(puerto, producto, versión, [(cve_id, kev), ...])]
    scan_id = db.add_scan(project_id, scan_type, scanned_ports=scanned_ports)
    host_id = db.add_host(scan_id, ip, status="up")
    for number, product, version, cves in ports:
        port_id = db.add_port(host_id, number, protocol="tcp", state="open")
        service_id = db.add_service(port_id, name="svc", product=product, version=version)
        for cve_id, kev in cves:
            finding_id = db.add_finding(host_id, service_id=service_id, title=cve_id,
                                        severity="high", source="nmap-vulners",
                                        cve_id=cve_id, cvss=7.5)
            if kev is not None:
                db.update_finding_kev(finding_id, kev)
    return scan_id


def _keys(items, field="port"):
    return [item[field] for item in items]


def test_parse_port_ranges():
    # Formato compacto de Nmap -> conjunto; None o texto no válido -> None
    assert parse_port_ranges("1,3-4,6-7") == {1, 3, 4, 6, 7}
    assert parse_port_ranges(None) is None
    assert parse_port_ranges("abc") is None


def test_compare_full_case(db):
    # Dos Nivel 2 con rango conocido: cada tipo de cambio en su lista y el texto del resumen
    project_id = db.add_project("Laboratorio", "10.0.0.5")
    old = _make_scan(db, project_id, "completo", "1-1000", [
        (21, "vsftpd", "2.3.4", [("CVE-2011-2523", 0)]),
        (22, "OpenSSH", "6.6.1p1", [("CVE-2023-38408", 0), ("CVE-2016-6210", 0)]),
        (80, "Apache httpd", "2.4.7", [("CVE-2017-7679", 0)]),
    ])
    new = _make_scan(db, project_id, "completo", "1-1000", [
        (22, "OpenSSH", "7.4", [("CVE-2023-38408", 1)]),
        (80, "Apache httpd", "2.4.7", [("CVE-2017-7679", 0)]),
        (443, "nginx", "1.18.0", [("CVE-2021-23017", 0)]),
    ])

    diff = compare_scans(db, new)

    assert diff["old_scan"]["id"] == old
    assert diff["new_scan"]["id"] == new
    assert diff["new_is_sentinel"] is False
    assert diff["hosts_new"] == [] and diff["hosts_gone"] == []
    assert _keys(diff["ports_new"]) == [443]
    assert diff["ports_new"][0]["product"] == "nginx"
    assert _keys(diff["ports_gone"]) == [21]
    assert diff["ports_unchecked"] == []
    assert len(diff["services_changed"]) == 1
    change = diff["services_changed"][0]
    assert change["port"] == 22
    assert change["before"] == {"product": "OpenSSH", "version": "6.6.1p1"}
    assert change["after"] == {"product": "OpenSSH", "version": "7.4"}
    assert _keys(diff["cves_new"], "cve_id") == ["CVE-2021-23017"]
    assert _keys(diff["cves_gone"], "cve_id") == ["CVE-2011-2523", "CVE-2016-6210"]
    assert _keys(diff["kev_new"], "cve_id") == ["CVE-2023-38408"]
    assert diff["summary"]["text"] == (
        "+1 puerto · −1 puerto · 1 servicio cambiado · +1 CVE · −2 CVE · +1 KEV"
    )


def test_compare_sentinel_scan(db):
    # Nivel 1 que solo miró 22 y 80: el 443 anterior queda sin comprobar y sus CVE no desaparecen
    project_id = db.add_project("Laboratorio", "10.0.0.5")
    _make_scan(db, project_id, "completo", "1-1000", [
        (22, "OpenSSH", "6.6.1p1", []),
        (80, "Apache httpd", "2.4.7", []),
        (443, "nginx", "1.18.0", [("CVE-2021-23017", 0)]),
    ])
    new = _make_scan(db, project_id, "ligero", "22,80", [
        (22, "OpenSSH", "6.6.1p1", []),
        (80, "Apache httpd", "2.4.7", []),
    ])

    diff = compare_scans(db, new)

    assert diff["new_is_sentinel"] is True
    assert _keys(diff["ports_unchecked"]) == [443]
    assert diff["ports_gone"] == []
    assert diff["cves_gone"] == []
    assert diff["summary"]["text"] == "Sin cambios"


def test_compare_unknown_range(db):
    # Escaneo nuevo sin scanned_ports (antiguo): lo que falta va a no comprobados
    project_id = db.add_project("Laboratorio", "10.0.0.5")
    _make_scan(db, project_id, "completo", "1-1000", [
        (22, "OpenSSH", "6.6.1p1", []),
        (80, "Apache httpd", "2.4.7", [("CVE-2017-7679", 0)]),
    ])
    new = _make_scan(db, project_id, "completo", None, [
        (22, "OpenSSH", "6.6.1p1", []),
    ])

    diff = compare_scans(db, new)

    assert diff["new_range_known"] is False
    assert _keys(diff["ports_unchecked"]) == [80]
    assert diff["ports_gone"] == []
    assert diff["cves_gone"] == []


def test_port_not_checked_by_previous_sentinel_is_first_seen(db):
    # Un puerto abierto en un Nivel 2 que el Nivel 1 anterior no miró: visto por primera vez
    project_id = db.add_project("Laboratorio", "10.0.0.5")
    _make_scan(db, project_id, "ligero", "22,80", [
        (22, "OpenSSH", "6.6.1p1", []),
        (80, "Apache httpd", "2.4.7", []),
    ])
    new = _make_scan(db, project_id, "completo", "1-1000", [
        (22, "OpenSSH", "6.6.1p1", []),
        (80, "Apache httpd", "2.4.7", []),
        (443, "nginx", "1.18.0", [("CVE-2021-23017", 0)]),
    ])

    diff = compare_scans(db, new)

    assert _keys(diff["ports_first_seen"]) == [443]
    assert diff["ports_new"] == []
    assert _keys(diff["cves_first_seen"], "cve_id") == ["CVE-2021-23017"]
    assert diff["cves_new"] == []
    # Lo visto por primera vez no cuenta como cambio
    assert diff["summary"]["has_changes"] is False
    assert diff["summary"]["text"] == "Sin cambios"


def test_port_with_unknown_previous_range_is_first_seen(db):
    # Con el rango del escaneo anterior desconocido (NULL), igual: visto por primera vez
    project_id = db.add_project("Laboratorio", "10.0.0.5")
    _make_scan(db, project_id, "completo", None, [
        (22, "OpenSSH", "6.6.1p1", []),
    ])
    new = _make_scan(db, project_id, "completo", "1-1000", [
        (22, "OpenSSH", "6.6.1p1", []),
        (443, "nginx", "1.18.0", []),
    ])

    diff = compare_scans(db, new)

    assert _keys(diff["ports_first_seen"]) == [443]
    assert diff["ports_new"] == []


def test_compare_errors_and_first_scan(db):
    # Escaneos de proyectos distintos -> ValueError; el primer escaneo no tiene con qué comparar
    first_project = db.add_project("Uno", "10.0.0.5")
    second_project = db.add_project("Dos", "10.0.0.6")
    first_scan = _make_scan(db, first_project, "completo", "1-1000", [])
    other_scan = _make_scan(db, second_project, "completo", "1-1000", [])

    with pytest.raises(ValueError):
        compare_scans(db, other_scan, first_scan)
    assert compare_scans(db, first_scan) is None


def test_parser_saves_scanned_ports(db):
    # El parser guarda el atributo services de <scaninfo protocol="tcp">
    project_id = db.add_project("Laboratorio", "10.0.0.5")

    vulners_scan = parse_nmap_xml(DATA_DIR / "nmap_vulners_sample.xml", db, project_id)
    sample_scan = parse_nmap_xml(DATA_DIR / "nmap_sample.xml", db, project_id)

    assert db.get_scan(vulners_scan)["scanned_ports"] == "1-1024,9929"
    assert db.get_scan(sample_scan)["scanned_ports"].startswith("1,3-4,6-7,9,13,")


def test_init_db_migrates_old_scan_table(tmp_path):
    # BD antigua con la tabla scan sin scanned_ports: init_db añade la columna sin perder datos
    db_path = tmp_path / "antigua.db"
    conn = sqlite3.connect(db_path)
    conn.executescript("""
        CREATE TABLE project (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            target TEXT NOT NULL,
            description TEXT,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE scan (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            project_id INTEGER NOT NULL,
            type TEXT NOT NULL CHECK (type IN ('completo', 'ligero')),
            nmap_args TEXT,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (project_id) REFERENCES project(id)
        );
        INSERT INTO project (name, target) VALUES ('Antiguo', '10.0.0.5');
        INSERT INTO scan (project_id, type, nmap_args) VALUES (1, 'completo', 'nmap -sV 10.0.0.5');
    """)
    conn.commit()
    conn.close()

    db = Database(db_path)
    try:
        db.init_db()
        columns = {row["name"] for row in db.conn.execute("PRAGMA table_info(scan)")}
        scans = db.get_scans(1)
    finally:
        db.close()

    assert "scanned_ports" in columns
    assert len(scans) == 1
    assert scans[0]["nmap_args"] == "nmap -sV 10.0.0.5"
    assert scans[0]["scanned_ports"] is None
