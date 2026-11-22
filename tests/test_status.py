import sqlite3

import pytest

from src.analysis.status import carry_over_status
from src.db.database import Database


@pytest.fixture
def db():
    # Base de datos en memoria con las tablas ya creadas
    database = Database(":memory:")
    database.init_db()
    yield database
    database.close()


def _finding_row(db, host_id, finding_id):
    # Devuelve la fila del finding indicado
    return next(f for f in db.get_findings(host_id) if f["id"] == finding_id)


def _scan_with_port(db, project_id, port_number=22):
    # Crea un escaneo con el host 10.0.0.5 y un servicio ssh en port_number/tcp;
    # devuelve (scan_id, host_id, service_id)
    scan_id = db.add_scan(project_id, "completo")
    host_id = db.add_host(scan_id, "10.0.0.5")
    port_id = db.add_port(host_id, port_number, protocol="tcp")
    service_id = db.add_service(port_id, name="ssh", product="OpenSSH")
    return scan_id, host_id, service_id


def _add_cve(db, host_id, service_id, cve_id):
    # Crea un finding nmap-vulners con la CVE indicada y devuelve su id
    return db.add_finding(host_id, service_id=service_id, title=cve_id,
                          source="nmap-vulners", cve_id=cve_id)


def _two_scans(db):
    # Escaneo 1 con CVE-A (falso_positivo + nota), CVE-B (verificado) y CVE-C (pendiente);
    # escaneo 2 con CVE-A, CVE-B, CVE-C y CVE-D. Devuelve (scan2, host2, {cve: id en scan2})
    project_id = db.add_project("Auditoría", "10.0.0.0/24")

    _, host1, service1 = _scan_with_port(db, project_id)
    a1 = _add_cve(db, host1, service1, "CVE-A")
    b1 = _add_cve(db, host1, service1, "CVE-B")
    _add_cve(db, host1, service1, "CVE-C")
    db.set_finding_status(a1, "falso_positivo", notes="Parcheado por Ubuntu")
    db.set_finding_status(b1, "verificado")

    scan2, host2, service2 = _scan_with_port(db, project_id)
    new_ids = {cve: _add_cve(db, host2, service2, cve)
               for cve in ("CVE-A", "CVE-B", "CVE-C", "CVE-D")}
    return scan2, host2, new_ids


def test_new_finding_is_pending_without_notes(db):
    # Un finding recién creado está "pendiente" y sin notas
    scan_id = db.add_scan(db.add_project("Auditoría", "10.0.0.0/24"), "completo")
    host_id = db.add_host(scan_id, "10.0.0.5")
    finding_id = db.add_finding(host_id, title="CVE-A", cve_id="CVE-A")

    finding = _finding_row(db, host_id, finding_id)
    assert finding["status"] == "pendiente"
    assert finding["notes"] is None


def test_set_finding_status_keeps_notes_when_none(db):
    # Cambia estado y notas; con notes=None cambia el estado y conserva las notas
    scan_id = db.add_scan(db.add_project("Auditoría", "10.0.0.0/24"), "completo")
    host_id = db.add_host(scan_id, "10.0.0.5")
    finding_id = db.add_finding(host_id, title="CVE-A", cve_id="CVE-A")

    db.set_finding_status(finding_id, "verificado", notes="Explotado en el lab")
    finding = _finding_row(db, host_id, finding_id)
    assert finding["status"] == "verificado"
    assert finding["notes"] == "Explotado en el lab"

    db.set_finding_status(finding_id, "descartado")
    finding = _finding_row(db, host_id, finding_id)
    assert finding["status"] == "descartado"
    assert finding["notes"] == "Explotado en el lab"


def test_set_finding_status_rejects_invalid_status(db):
    # Un estado que no está en el CHECK del schema lanza IntegrityError
    scan_id = db.add_scan(db.add_project("Auditoría", "10.0.0.0/24"), "completo")
    host_id = db.add_host(scan_id, "10.0.0.5")
    finding_id = db.add_finding(host_id, title="CVE-A", cve_id="CVE-A")

    with pytest.raises(sqlite3.IntegrityError):
        db.set_finding_status(finding_id, "resuelto")


def test_carry_over_status_copies_reviewed_findings(db):
    # A hereda falso_positivo con su nota, B hereda verificado; C y D siguen pendientes
    scan2, host2, ids = _two_scans(db)

    assert carry_over_status(db, scan2) == 2

    a = _finding_row(db, host2, ids["CVE-A"])
    assert a["status"] == "falso_positivo"
    assert a["notes"] == "Parcheado por Ubuntu"
    assert _finding_row(db, host2, ids["CVE-B"])["status"] == "verificado"
    for cve in ("CVE-C", "CVE-D"):
        finding = _finding_row(db, host2, ids[cve])
        assert finding["status"] == "pendiente"
        assert finding["notes"] is None


def test_carry_over_status_does_not_overwrite_new_scan(db):
    # Si CVE-B ya está "descartado" en el escaneo 2, no se pisa con "verificado"
    scan2, host2, ids = _two_scans(db)
    db.set_finding_status(ids["CVE-B"], "descartado")

    carry_over_status(db, scan2)

    assert _finding_row(db, host2, ids["CVE-B"])["status"] == "descartado"


def test_carry_over_status_requires_same_port(db):
    # La misma CVE en otro puerto del mismo host no se empareja
    project_id = db.add_project("Auditoría", "10.0.0.0/24")
    scan1, host1, service1 = _scan_with_port(db, project_id, port_number=22)
    old = _add_cve(db, host1, service1, "CVE-A")
    db.set_finding_status(old, "verificado")
    scan2, host2, service2 = _scan_with_port(db, project_id, port_number=2222)
    new = _add_cve(db, host2, service2, "CVE-A")

    assert carry_over_status(db, scan2, previous_scan_id=scan1) == 0
    assert _finding_row(db, host2, new)["status"] == "pendiente"


def test_carry_over_status_uses_previous_scan(db):
    # Sin previous_scan_id usa el escaneo anterior; sobre el primero devuelve 0
    project_id = db.add_project("Auditoría", "10.0.0.0/24")
    scan1, host1, service1 = _scan_with_port(db, project_id)
    old = _add_cve(db, host1, service1, "CVE-A")
    db.set_finding_status(old, "verificado")
    scan2, host2, service2 = _scan_with_port(db, project_id)
    new = _add_cve(db, host2, service2, "CVE-A")

    assert carry_over_status(db, scan1) == 0
    assert carry_over_status(db, scan2) == 1
    assert _finding_row(db, host2, new)["status"] == "verificado"
