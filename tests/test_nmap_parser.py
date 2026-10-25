from pathlib import Path

import pytest

from src.db.database import Database
from src.parsers.nmap import parse_nmap_xml

# XML de ejemplo, localizado respecto a este archivo de test
SAMPLE_XML = Path(__file__).resolve().parent / "data" / "nmap_sample.xml"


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

    assert parse_nmap_xml(SAMPLE_XML, db, project_id) == 1

    hosts = db.get_hosts(project_id)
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
