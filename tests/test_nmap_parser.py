from pathlib import Path

import pytest

from src.db.database import Database
from src.parsers.nmap import parse_nmap_xml

# XML de ejemplo, localizado respecto a este archivo de test
SAMPLE_XML = Path(__file__).resolve().parent / "data" / "nmap_sample.xml"

# Valor del atributo "args" de <nmaprun> en el XML de ejemplo
SAMPLE_ARGS = "nmap -sV -O -oX tests/data/nmap_sample.xml scanme.nmap.org"


@pytest.fixture
def db():
    # Base de datos en memoria con las tablas ya creadas
    database = Database(":memory:")
    database.init_db()
    yield database
    database.close()


def test_parse_nmap_sample_xml(db):
    # El parser guarda el host de scanme.nmap.org con sus 4 puertos y el servicio ssh en el 22
    project_id = db.add_project("Scanme", "scanme.nmap.org")

    scan_id = parse_nmap_xml(SAMPLE_XML, db, project_id)

    hosts = db.get_hosts(scan_id)
    assert len(hosts) == 1
    host = hosts[0]
    assert host["ip"] == "45.33.32.156"
    assert host["hostname"] == "scanme.nmap.org"
    assert host["mac"] is None

    ports = db.get_ports(host["id"])
    assert len(ports) == 4
    ports_by_number = {port["number"]: port for port in ports}
    assert set(ports_by_number) == {22, 53, 80, 9929}

    services = db.get_services(ports_by_number[22]["id"])
    assert any(service["name"] == "ssh" for service in services)


def test_parse_creates_scan_with_type_and_args(db):
    # El escaneo creado tiene el tipo indicado y los nmap_args leídos de <nmaprun args="...">
    project_id = db.add_project("Scanme", "scanme.nmap.org")

    scan_id = parse_nmap_xml(SAMPLE_XML, db, project_id, scan_type="ligero")

    scans = db.get_scans(project_id)
    assert len(scans) == 1
    assert scans[0]["id"] == scan_id
    assert scans[0]["type"] == "ligero"
    assert scans[0]["nmap_args"] == SAMPLE_ARGS


def test_parse_twice_creates_separate_scans(db):
    # Parsear dos veces el mismo XML crea dos escaneos, cada uno con sus propios hosts
    project_id = db.add_project("Scanme", "scanme.nmap.org")

    first_scan = parse_nmap_xml(SAMPLE_XML, db, project_id)
    second_scan = parse_nmap_xml(SAMPLE_XML, db, project_id)

    assert first_scan != second_scan
    assert [scan["id"] for scan in db.get_scans(project_id)] == [first_scan, second_scan]

    first_hosts = db.get_hosts(first_scan)
    second_hosts = db.get_hosts(second_scan)
    assert len(first_hosts) == 1
    assert len(second_hosts) == 1
    assert first_hosts[0]["scan_id"] == first_scan
    assert second_hosts[0]["scan_id"] == second_scan
    assert first_hosts[0]["id"] != second_hosts[0]["id"]
