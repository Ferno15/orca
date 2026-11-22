import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from src.db.database import Database
from src.parsers.nmap import parse_nmap_xml
from src.parsers.vulners import cvss_to_severity, parse_vulners

DATA_DIR = Path(__file__).resolve().parent / "data"
VULNERS_XML = DATA_DIR / "nmap_vulners_sample.xml"
SAMPLE_XML = DATA_DIR / "nmap_sample.xml"


@pytest.fixture
def db():
    # Base de datos en memoria con las tablas ya creadas
    database = Database(":memory:")
    database.init_db()
    yield database
    database.close()


def _vulners_script(port_number):
    # Devuelve el <script id="vulners"> del puerto indicado en el XML de vulners
    root = ET.parse(VULNERS_XML).getroot()
    return root.find(f".//port[@portid='{port_number}']/script[@id='vulners']")


def _parse_vulners_sample(db):
    # Parsea el XML de vulners y devuelve (host_id, {número de puerto: service_id})
    project_id = db.add_project("Vulners", "10.0.0.5")
    scan_id = parse_nmap_xml(VULNERS_XML, db, project_id)
    host = db.get_hosts(scan_id)[0]
    service_ids = {}
    for port in db.get_ports(host["id"]):
        services = db.get_services(port["id"])
        service_ids[port["number"]] = services[0]["id"]
    return host["id"], service_ids


def test_parse_vulners_only_cves_without_duplicates():
    # Solo las entradas de tipo cve; sin exploits ni mend, y CVE-2023-38408 una sola vez
    ssh_vulns = parse_vulners(_vulners_script(22))
    assert ssh_vulns == [
        {"cve_id": "CVE-2023-38408", "cvss": 9.8, "cpe": "cpe:/a:openbsd:openssh:6.6.1p1"},
        {"cve_id": "CVE-2016-6515", "cvss": 7.8, "cpe": "cpe:/a:openbsd:openssh:6.6.1p1"},
        {"cve_id": "CVE-2021-36368", "cvss": 3.7, "cpe": "cpe:/a:openbsd:openssh:6.6.1p1"},
    ]

    http_vulns = parse_vulners(_vulners_script(80))
    assert http_vulns == [
        {"cve_id": "CVE-2017-7679", "cvss": 9.8, "cpe": "cpe:/a:apache:http_server:2.4.7"},
    ]


def test_cvss_to_severity_limits():
    # Límites de cada rango CVSS v3 en la escala de severidad de findings.py
    cases = {
        10.0: "critical",
        9.0: "critical",
        8.9: "high",
        7.0: "high",
        6.9: "medium",
        4.0: "medium",
        3.9: "low",
        0.1: "low",
        0.0: "info",
        None: "info",
    }
    for cvss, expected in cases.items():
        assert cvss_to_severity(cvss) == expected, cvss


def test_parse_nmap_xml_creates_vulners_findings(db):
    # 4 findings nmap-vulners con cve_id y cvss correctos: 3 en el servicio del 22 y 1 en el del 80
    host_id, service_ids = _parse_vulners_sample(db)

    findings = [f for f in db.get_findings(host_id) if f["source"] == "nmap-vulners"]
    assert len(findings) == 4

    by_cve = {f["cve_id"]: f for f in findings}
    expected = {
        "CVE-2023-38408": (9.8, "critical", 22),
        "CVE-2016-6515": (7.8, "high", 22),
        "CVE-2021-36368": (3.7, "low", 22),
        "CVE-2017-7679": (9.8, "critical", 80),
    }
    assert set(by_cve) == set(expected)
    for cve_id, (cvss, severity, port_number) in expected.items():
        finding = by_cve[cve_id]
        assert finding["title"] == cve_id
        assert finding["cvss"] == cvss
        assert finding["severity"] == severity
        assert finding["service_id"] == service_ids[port_number]
        assert f"https://vulners.com/cve/{cve_id}" in finding["description"]


def test_service_without_vulners_has_no_findings(db):
    # El servicio del puerto 9929 no tiene script vulners y no recibe findings
    host_id, service_ids = _parse_vulners_sample(db)

    findings = db.get_findings(host_id)
    assert all(f["service_id"] != service_ids[9929] for f in findings)


def test_sample_without_vulners_creates_no_vulners_findings(db):
    # El nmap_sample.xml de siempre no tiene script vulners: ningún finding nmap-vulners
    project_id = db.add_project("Scanme", "scanme.nmap.org")
    scan_id = parse_nmap_xml(SAMPLE_XML, db, project_id)

    for host in db.get_hosts(scan_id):
        findings = db.get_findings(host["id"])
        assert all(f["source"] != "nmap-vulners" for f in findings)
