import pytest

from src.analysis.ranking import rank_findings, score_finding
from src.db.database import Database


@pytest.fixture
def db():
    # Base de datos en memoria con las tablas ya creadas
    database = Database(":memory:")
    database.init_db()
    yield database
    database.close()


def _finding(kev=0, kev_ransomware=None, epss=None, cvss=None):
    # Finding mínimo para score_finding (solo los campos que usa)
    return {"kev": kev, "kev_ransomware": kev_ransomware, "epss": epss, "cvss": cvss}


def _exploit(type, verified=0):
    # Exploit mínimo para score_finding (solo los campos que usa)
    return {"type": type, "verified": verified}


# --- score_finding ---

def test_score_without_data_is_zero():
    # Sin exploits, kev 0, epss y cvss None: 0 puntos y sin resumen
    result = score_finding(_finding(), [])

    assert result["score"] == 0.0
    assert result["summary"] == ""


def test_score_kev_ransomware_epss_cvss():
    # KEV con ransomware (25) + EPSS 0.99999 (20.0) + CVSS 9.0 (13.5) = 58.5
    result = score_finding(
        _finding(kev=1, kev_ransomware="Known", epss=0.99999, cvss=9.0), []
    )

    assert result["score"] == 58.5
    assert result["breakdown"] == {"exploit": 0.0, "kev": 25.0, "epss": 20.0, "cvss": 13.5}
    assert result["summary"] == "En KEV · usada en ransomware · EPSS 99.9 % · CVSS 9.0"


def test_score_kev_without_ransomware():
    # KEV sin ransomware (20) + EPSS 0.99957 (19.99) + CVSS 9.1 (13.65) = 53.6
    result = score_finding(
        _finding(kev=1, kev_ransomware="Unknown", epss=0.99957, cvss=9.1), []
    )

    assert result["score"] == 53.6


def test_score_exploit_component():
    # Mejor tipo de exploit + bonus de verificado, sin pasar de EXPLOIT_MAX
    cases = [
        ([_exploit("remote")], 35.0),
        ([_exploit("remote", verified=1)], 40.0),
        ([_exploit("local")], 20.0),
        ([_exploit("local", verified=1)], 25.0),
        ([_exploit("dos", verified=1)], 5.0),
        ([_exploit("remote"), _exploit("dos", verified=1)], 35.0),
        ([_exploit("remote", verified=1), _exploit("webapps", verified=1)], 40.0),
        ([_exploit("shellcode")], 0.0),
    ]
    for exploits, expected in cases:
        result = score_finding(_finding(), exploits)
        assert result["breakdown"]["exploit"] == expected, exploits

    # El bonus solo cuenta si el verificado es del tipo que da los puntos
    result = score_finding(_finding(), [_exploit("local", verified=1), _exploit("remote")])
    assert result["breakdown"]["exploit"] == 35.0
    assert result["summary"].startswith("Exploit remoto público")
    assert "(verificado)" not in result["summary"]

    # Con tipos empatados, el resumen nombra el que tiene exploit verificado
    result = score_finding(_finding(), [_exploit("remote"), _exploit("webapps", verified=1)])
    assert result["breakdown"]["exploit"] == 40.0
    assert result["summary"].startswith("Exploit web público (verificado)")


def test_score_summary_with_exploit():
    # Exploit remoto verificado (40) + EPSS 0.5 (10) + CVSS 5.0 (7.5) = 57.5
    result = score_finding(
        _finding(kev=0, epss=0.5, cvss=5.0), [_exploit("remote", verified=1)]
    )

    assert result["score"] == 57.5
    assert result["summary"] == (
        "Exploit remoto público (verificado) · EPSS 50.0 % · CVSS 5.0"
    )


# --- rank_findings ---

def _new_scan_with_host(db, project_id=None):
    # Crea (si hace falta) un proyecto, un escaneo y un host; devuelve (project_id, scan_id, host_id)
    if project_id is None:
        project_id = db.add_project("Auditoría", "10.0.0.0/24")
    scan_id = db.add_scan(project_id, "completo")
    host_id = db.add_host(scan_id, "10.0.0.5")
    return project_id, scan_id, host_id


def _add_service(db, host_id, number, name, product):
    # Crea un puerto tcp con su servicio y devuelve el id del servicio
    port_id = db.add_port(host_id, number, protocol="tcp")
    return db.add_service(port_id, name=name, product=product)


def _add_cve_finding(db, host_id, cve_id, service_id=None, cvss=None, kev=None,
                     ransomware=None, epss=None):
    # Crea un finding con CVE y, si se indican, sus datos de KEV y EPSS
    finding_id = db.add_finding(host_id, service_id=service_id, title=cve_id,
                                source="nmap-vulners", cve_id=cve_id, cvss=cvss)
    if kev is not None:
        db.update_finding_kev(finding_id, kev, ransomware=ransomware)
    if epss is not None:
        db.update_finding_epss(finding_id, epss, 0.5)
    return finding_id


def test_rank_findings_order_and_fields(db):
    # F1 (58.5), F2 (57.5) y F3 (14.7) en ese orden; el finding de orca-rules no entra
    _, scan_id, host_id = _new_scan_with_host(db)
    http_id = _add_service(db, host_id, 80, "http", "Apache httpd")
    ssh_id = _add_service(db, host_id, 22, "ssh", "OpenSSH")
    smb_id = _add_service(db, host_id, 445, "microsoft-ds", "Samba smbd")

    f1 = _add_cve_finding(db, host_id, "CVE-2021-40438", service_id=http_id, cvss=9.0,
                          kev=1, ransomware="Known", epss=0.99999)
    f2 = _add_cve_finding(db, host_id, "CVE-2016-6210", service_id=ssh_id, cvss=5.0,
                          epss=0.5)
    db.add_exploit(f2, 40136, type="remote", verified=1, source="exploit-db")
    f3 = _add_cve_finding(db, host_id, "CVE-2017-7494", service_id=smb_id, cvss=9.8)
    db.add_finding(host_id, service_id=http_id, title="Servicio HTTP sin cifrar",
                   severity="info", source="orca-rules")

    ranking = rank_findings(db, scan_id)

    assert [r["finding_id"] for r in ranking] == [f1, f2, f3]
    assert [r["score"] for r in ranking] == [58.5, 57.5, 14.7]
    assert [r["port"] for r in ranking] == [80, 22, 445]
    assert [r["product"] for r in ranking] == ["Apache httpd", "OpenSSH", "Samba smbd"]
    assert [r["exploit_count"] for r in ranking] == [0, 1, 0]


def test_rank_findings_tie_break_by_epss(db):
    # A (cvss 10, epss 0) y B (epss 0.75, cvss 0) empatan a 15.0: B va antes por EPSS
    _, scan_id, host_id = _new_scan_with_host(db)
    a = _add_cve_finding(db, host_id, "CVE-2000-0001", cvss=10.0, epss=0.0)
    b = _add_cve_finding(db, host_id, "CVE-2000-0002", cvss=0.0, epss=0.75)

    ranking = rank_findings(db, scan_id)

    assert [r["score"] for r in ranking] == [15.0, 15.0]
    assert [r["finding_id"] for r in ranking] == [b, a]


def test_rank_findings_only_given_scan(db):
    # Un finding de otro escaneo del mismo proyecto no aparece en el ranking
    project_id, first_scan, first_host = _new_scan_with_host(db)
    _, _, second_host = _new_scan_with_host(db, project_id)
    first_finding = _add_cve_finding(db, first_host, "CVE-2021-40438", cvss=9.0)
    _add_cve_finding(db, second_host, "CVE-2021-40438", cvss=9.0)

    ranking = rank_findings(db, first_scan)

    assert [r["finding_id"] for r in ranking] == [first_finding]


def test_rank_findings_excludes_dismissed_by_default(db):
    # Falsos positivos y descartados quedan fuera por defecto; con include_dismissed salen todos
    _, scan_id, host_id = _new_scan_with_host(db)
    false_positive = _add_cve_finding(db, host_id, "CVE-2000-0001", cvss=9.0)
    dismissed = _add_cve_finding(db, host_id, "CVE-2000-0002", cvss=8.0)
    verified = _add_cve_finding(db, host_id, "CVE-2000-0003", cvss=7.0)
    pending = _add_cve_finding(db, host_id, "CVE-2000-0004", cvss=6.0)
    db.set_finding_status(false_positive, "falso_positivo")
    db.set_finding_status(dismissed, "descartado")
    db.set_finding_status(verified, "verificado")

    ranking = rank_findings(db, scan_id)
    assert {r["finding_id"]: r["status"] for r in ranking} == {
        verified: "verificado",
        pending: "pendiente",
    }

    ranking = rank_findings(db, scan_id, include_dismissed=True)
    assert {r["finding_id"]: r["status"] for r in ranking} == {
        false_positive: "falso_positivo",
        dismissed: "descartado",
        verified: "verificado",
        pending: "pendiente",
    }
