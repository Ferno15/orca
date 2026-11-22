import pytest

from src.analysis.ranking import rank_findings
from src.analysis.summary import summarize_services
from src.db.database import Database


@pytest.fixture
def db():
    # Base de datos en memoria con las tablas ya creadas
    database = Database(":memory:")
    database.init_db()
    yield database
    database.close()


def _new_scan_with_host(db):
    # Crea un proyecto, un escaneo y un host; devuelve (scan_id, host_id)
    project_id = db.add_project("Auditoría", "10.0.0.0/24")
    scan_id = db.add_scan(project_id, "completo")
    host_id = db.add_host(scan_id, "10.0.0.5")
    return scan_id, host_id


def _add_service(db, host_id, number, name, product):
    # Crea un puerto tcp con su servicio y devuelve el id del servicio
    port_id = db.add_port(host_id, number, protocol="tcp")
    return db.add_service(port_id, name=name, product=product)


def _add_cve(db, host_id, service_id, cve_id, severity, cvss):
    # Crea un finding nmap-vulners con CVE, severidad y CVSS; devuelve su id
    return db.add_finding(host_id, service_id=service_id, title=cve_id,
                          severity=severity, source="nmap-vulners",
                          cve_id=cve_id, cvss=cvss)


def test_summarize_services_counts_and_order(db):
    # El 80 (mejor CVE) sale antes que el 22; los recuentos del 22 son correctos
    scan_id, host_id = _new_scan_with_host(db)
    ssh_id = _add_service(db, host_id, 22, "ssh", "OpenSSH")
    http_id = _add_service(db, host_id, 80, "http", "Apache httpd")

    # Puerto 22: una CVE en KEV (critical), otra con exploit remoto (high) y otra medium
    in_kev = _add_cve(db, host_id, ssh_id, "CVE-2000-0001", "critical", 9.8)
    db.update_finding_kev(in_kev, 1, ransomware="Unknown")
    with_exploit = _add_cve(db, host_id, ssh_id, "CVE-2000-0002", "high", 7.5)
    db.add_exploit(with_exploit, 40136, type="remote", verified=0, source="exploit-db")
    _add_cve(db, host_id, ssh_id, "CVE-2000-0003", "medium", 5.0)

    # Puerto 80: una sola CVE con más puntuación que cualquiera del 22
    top_http = _add_cve(db, host_id, http_id, "CVE-2021-40438", "critical", 9.8)
    db.update_finding_kev(top_http, 1, ransomware="Known")
    db.update_finding_epss(top_http, 0.99999, 0.99997)
    db.add_exploit(top_http, 99999, type="remote", verified=1, source="exploit-db")

    summary = summarize_services(db, scan_id)

    assert [s["port"] for s in summary] == [80, 22]
    ssh = summary[1]
    assert ssh["service_id"] == ssh_id
    assert ssh["cve_count"] == 3
    assert ssh["kev_count"] == 1
    assert ssh["exploit_count"] == 1
    assert ssh["remote_exploit_count"] == 1
    assert ssh["severity_counts"] == {
        "critical": 1, "high": 1, "medium": 1, "low": 0, "info": 0,
    }
    assert ssh["max_epss"] is None

    # top coincide con la primera CVE de cada servicio en rank_findings
    ranking = rank_findings(db, scan_id)
    for service in summary:
        first = next(r for r in ranking if r["service_id"] == service["service_id"])
        assert service["top"] == {
            "cve_id": first["cve_id"],
            "score": first["score"],
            "summary": first["summary"],
        }
    assert summary[0]["top"]["cve_id"] == "CVE-2021-40438"


def test_summarize_services_dismissed_findings(db):
    # Un falso positivo no cuenta por defecto y sí con include_dismissed=True
    scan_id, host_id = _new_scan_with_host(db)
    ssh_id = _add_service(db, host_id, 22, "ssh", "OpenSSH")
    _add_cve(db, host_id, ssh_id, "CVE-2000-0001", "high", 7.5)
    false_positive = _add_cve(db, host_id, ssh_id, "CVE-2000-0002", "critical", 9.8)
    db.set_finding_status(false_positive, "falso_positivo")

    summary = summarize_services(db, scan_id)
    assert summary[0]["cve_count"] == 1
    assert summary[0]["severity_counts"]["critical"] == 0

    summary = summarize_services(db, scan_id, include_dismissed=True)
    assert summary[0]["cve_count"] == 2
    assert summary[0]["severity_counts"]["critical"] == 1


def test_summarize_services_skips_services_without_cves(db):
    # Un servicio sin findings con CVE (solo uno de orca-rules) no aparece
    scan_id, host_id = _new_scan_with_host(db)
    ssh_id = _add_service(db, host_id, 22, "ssh", "OpenSSH")
    http_id = _add_service(db, host_id, 80, "http", "Apache httpd")
    _add_cve(db, host_id, ssh_id, "CVE-2000-0001", "high", 7.5)
    db.add_finding(host_id, service_id=http_id, title="Servicio HTTP sin cifrar",
                   severity="info", source="orca-rules")

    summary = summarize_services(db, scan_id)

    assert [s["service_id"] for s in summary] == [ssh_id]
