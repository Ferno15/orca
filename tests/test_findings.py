import pytest

from src.db.database import Database
from src.rules.findings import generate_findings


@pytest.fixture
def db():
    # Base de datos en memoria con las tablas ya creadas
    database = Database(":memory:")
    database.init_db()
    yield database
    database.close()


def _add_service(db, host_id, number, name):
    # Crea un puerto tcp con un servicio y devuelve el id del servicio
    port_id = db.add_port(host_id, number, protocol="tcp")
    return db.add_service(port_id, name=name)


def _new_host(db):
    # Crea un proyecto con un escaneo y un host, y devuelve (scan_id, host_id)
    project_id = db.add_project("Auditoría", "10.0.0.0/24")
    scan_id = db.add_scan(project_id, "completo")
    host_id = db.add_host(scan_id, "10.0.0.5")
    return scan_id, host_id


def test_detects_by_service_name(db):
    # Un servicio "http" en el puerto 80 genera un finding info de orca-rules
    scan_id, host_id = _new_host(db)
    service_id = _add_service(db, host_id, 80, "http")

    assert generate_findings(db, scan_id) == 1

    findings = db.get_findings(host_id)
    assert len(findings) == 1
    assert findings[0]["service_id"] == service_id
    assert findings[0]["source"] == "orca-rules"
    assert findings[0]["severity"] == "info"


def test_detects_by_alias(db):
    # Los nombres de Nmap ms-sql-s y ms-wbt-server se traducen a mssql y rdp
    scan_id, host_id = _new_host(db)
    mssql_id = _add_service(db, host_id, 1433, "ms-sql-s")
    rdp_id = _add_service(db, host_id, 3389, "ms-wbt-server")

    assert generate_findings(db, scan_id) == 2

    severities = {f["service_id"]: f["severity"] for f in db.get_findings(host_id)}
    assert severities == {mssql_id: "high", rdp_id: "medium"}


def test_service_without_rule_creates_no_finding(db):
    # Un servicio "ssh" no tiene regla y no genera ningún finding
    scan_id, host_id = _new_host(db)
    _add_service(db, host_id, 22, "ssh")

    assert generate_findings(db, scan_id) == 0
    assert db.get_findings(host_id) == []


def test_microsoft_ds_is_not_mapped_to_mssql(db):
    # microsoft-ds (SMB, 445) no debe tratarse como mssql ni generar findings
    scan_id, host_id = _new_host(db)
    _add_service(db, host_id, 445, "microsoft-ds")

    assert generate_findings(db, scan_id) == 0
    assert db.get_findings(host_id) == []


def test_findings_only_for_hosts_of_given_scan(db):
    # generate_findings sobre un escaneo no toca los hosts de otro escaneo del mismo proyecto
    project_id = db.add_project("Auditoría", "10.0.0.0/24")
    first_scan = db.add_scan(project_id, "completo")
    second_scan = db.add_scan(project_id, "ligero")
    first_host = db.add_host(first_scan, "10.0.0.5")
    second_host = db.add_host(second_scan, "10.0.0.5")
    _add_service(db, first_host, 80, "http")
    _add_service(db, second_host, 80, "http")

    assert generate_findings(db, first_scan) == 1

    assert len(db.get_findings(first_host)) == 1
    assert db.get_findings(second_host) == []
