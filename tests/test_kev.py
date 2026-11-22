from pathlib import Path

import pytest

from src.db.database import Database
from src.enrichment.kev import enrich_kev, load_kev

# Catálogo KEV de ejemplo con la estructura real. Son reales los cveID,
# vulnerabilityName, dateAdded y knownRansomwareCampaignUse de las dos entradas;
# shortDescription y el resto de textos (title, vendorProject, product,
# requiredAction, forensicTriage, notes...) son TEXTO DE RELLENO.
SAMPLE_KEV = Path(__file__).resolve().parent / "data" / "kev_sample.json"


@pytest.fixture
def db():
    # Base de datos en memoria con las tablas ya creadas
    database = Database(":memory:")
    database.init_db()
    yield database
    database.close()


def _new_scan_with_host(db, project_id=None):
    # Crea (si hace falta) un proyecto, un escaneo y un host; devuelve (project_id, scan_id, host_id)
    if project_id is None:
        project_id = db.add_project("Auditoría", "10.0.0.0/24")
    scan_id = db.add_scan(project_id, "completo")
    host_id = db.add_host(scan_id, "10.0.0.5")
    return project_id, scan_id, host_id


def _add_cve_finding(db, host_id, cve_id):
    # Crea un finding nmap-vulners con la CVE indicada y devuelve su id
    return db.add_finding(host_id, title=cve_id, source="nmap-vulners", cve_id=cve_id)


def _scan_with_three_findings(db):
    # Escaneo con un finding CVE-2021-40438 (en KEV), otro CVE-2018-15473 (no está)
    # y otro de orca-rules sin cve_id; devuelve (scan_id, host_id, (ids de los 3 findings))
    _, scan_id, host_id = _new_scan_with_host(db)
    in_kev = _add_cve_finding(db, host_id, "CVE-2021-40438")
    not_in_kev = _add_cve_finding(db, host_id, "CVE-2018-15473")
    rules = db.add_finding(host_id, title="Servicio HTTP sin cifrar",
                           severity="info", source="orca-rules")
    return scan_id, host_id, (in_kev, not_in_kev, rules)


def _findings_by_id(db, host_id):
    # Findings del host indexados por id
    return {f["id"]: f for f in db.get_findings(host_id)}


def test_load_kev_fields():
    # load_kev devuelve las 2 CVE con fecha, ransomware, nombre y descripción
    kev = load_kev(SAMPLE_KEV)

    assert set(kev) == {"CVE-2021-40438", "CVE-2024-38475"}
    assert kev["CVE-2021-40438"] == {
        "date_added": "2021-12-01",
        "ransomware": "Known",
        "name": "Apache HTTP Server-Side Request Forgery (SSRF)",
        "description": "Texto de relleno: descripción de CVE-2021-40438.",
    }
    assert kev["CVE-2024-38475"] == {
        "date_added": "2025-05-01",
        "ransomware": "Unknown",
        "name": "Apache HTTP Server Improper Escaping of Output Vulnerability",
        "description": "Texto de relleno: descripción de CVE-2024-38475.",
    }


def test_enrich_kev_marks_findings(db):
    # El finding en KEV queda a 1 con sus datos, el otro a 0 y el de reglas sin comprobar
    scan_id, host_id, (in_kev, not_in_kev, rules) = _scan_with_three_findings(db)

    assert enrich_kev(db, scan_id, path=SAMPLE_KEV) == 1

    findings = _findings_by_id(db, host_id)
    assert findings[in_kev]["kev"] == 1
    assert findings[in_kev]["kev_date_added"] == "2021-12-01"
    assert findings[in_kev]["kev_ransomware"] == "Known"
    assert findings[in_kev]["kev_name"] == "Apache HTTP Server-Side Request Forgery (SSRF)"

    assert findings[not_in_kev]["kev"] == 0
    for field in ("kev_date_added", "kev_ransomware", "kev_name", "kev_description"):
        assert findings[not_in_kev][field] is None

    assert findings[rules]["kev"] is None


def test_enrich_kev_twice_same_result(db):
    # Ejecutarlo dos veces devuelve 1 las dos veces y deja los mismos valores
    scan_id, host_id, (in_kev, not_in_kev, rules) = _scan_with_three_findings(db)

    assert enrich_kev(db, scan_id, path=SAMPLE_KEV) == 1
    first = {fid: dict(f) for fid, f in _findings_by_id(db, host_id).items()}
    assert enrich_kev(db, scan_id, path=SAMPLE_KEV) == 1
    second = {fid: dict(f) for fid, f in _findings_by_id(db, host_id).items()}

    assert first == second
    assert second[in_kev]["kev"] == 1
    assert second[not_in_kev]["kev"] == 0
    assert second[rules]["kev"] is None


def test_enrich_kev_only_given_scan(db):
    # Otro escaneo del mismo proyecto con la misma CVE queda sin comprobar
    project_id, first_scan, first_host = _new_scan_with_host(db)
    _, _, second_host = _new_scan_with_host(db, project_id)
    first_finding = _add_cve_finding(db, first_host, "CVE-2021-40438")
    second_finding = _add_cve_finding(db, second_host, "CVE-2021-40438")

    assert enrich_kev(db, first_scan, path=SAMPLE_KEV) == 1

    assert _findings_by_id(db, first_host)[first_finding]["kev"] == 1
    assert _findings_by_id(db, second_host)[second_finding]["kev"] is None


def test_enrich_kev_missing_file_raises(db, tmp_path):
    # Si el archivo KEV no existe se lanza FileNotFoundError
    _, scan_id, _ = _new_scan_with_host(db)

    with pytest.raises(FileNotFoundError):
        enrich_kev(db, scan_id, path=tmp_path / "no_existe.json")
