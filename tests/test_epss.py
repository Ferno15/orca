import gzip

import pytest

from src.db.database import Database
from src.enrichment.epss import enrich_epss, load_epss

# Texto real del CSV de EPSS (recortado a 3 filas). El .gz se crea en tmp_path
# en cada test; no se guarda ningún archivo comprimido en el repositorio.
EPSS_COMMENT = "#model_version:v2026.06.15,score_date:2026-11-22T12:03:04Z\n"
EPSS_BODY = (
    "cve,epss,percentile\n"
    "CVE-2021-40438,0.99999,0.99997\n"
    "CVE-2018-15473,0.98675,0.99925\n"
    "CVE-2016-6210,0.89814,0.99795\n"
)

EXPECTED_SCORES = {
    "CVE-2021-40438": (0.99999, 0.99997),
    "CVE-2018-15473": (0.98675, 0.99925),
    "CVE-2016-6210": (0.89814, 0.99795),
}


@pytest.fixture
def db():
    # Base de datos en memoria con las tablas ya creadas
    database = Database(":memory:")
    database.init_db()
    yield database
    database.close()


def _write_gzip(path, text):
    # Escribe text comprimido en gzip en path y devuelve la ruta
    with gzip.open(path, "wt", encoding="utf-8", newline="") as f:
        f.write(text)
    return path


@pytest.fixture
def epss_path(tmp_path):
    # Archivo EPSS comprimido con la línea de comentario real
    return _write_gzip(tmp_path / "epss.csv.gz", EPSS_COMMENT + EPSS_BODY)


def test_load_epss_reads_scores_and_date(epss_path):
    # Lee las 3 CVE y la fecha del comentario (solo AAAA-MM-DD)
    scores, score_date = load_epss(epss_path)

    assert scores == EXPECTED_SCORES
    assert score_date == "2026-11-22"


def test_load_epss_without_comment(tmp_path):
    # Sin línea de comentario: score_date None y las CVE se leen igual
    path = _write_gzip(tmp_path / "epss.csv.gz", EPSS_BODY)

    scores, score_date = load_epss(path)

    assert scores == EXPECTED_SCORES
    assert score_date is None


def test_load_epss_filters_cves(epss_path):
    # Con un conjunto de CVE solo se devuelven esas
    scores, _ = load_epss(epss_path, cves={"CVE-2016-6210"})

    assert scores == {"CVE-2016-6210": (0.89814, 0.99795)}


def test_enrich_epss_updates_findings(db, epss_path):
    # Solo el finding cuya CVE está en el archivo recibe EPSS; los demás quedan NULL
    project_id = db.add_project("Auditoría", "10.0.0.0/24")
    scan_id = db.add_scan(project_id, "completo")
    host_id = db.add_host(scan_id, "10.0.0.5")
    in_file = db.add_finding(host_id, title="CVE-2021-40438",
                             source="nmap-vulners", cve_id="CVE-2021-40438")
    not_in_file = db.add_finding(host_id, title="CVE-2099-0001",
                                 source="nmap-vulners", cve_id="CVE-2099-0001")
    rules = db.add_finding(host_id, title="Servicio HTTP sin cifrar",
                           severity="info", source="orca-rules")

    assert enrich_epss(db, scan_id, path=epss_path) == 1

    findings = {f["id"]: f for f in db.get_findings(host_id)}
    assert findings[in_file]["epss"] == 0.99999
    assert findings[in_file]["epss_percentile"] == 0.99997
    assert findings[in_file]["epss_date"] == "2026-11-22"
    for finding_id in (not_in_file, rules):
        for field in ("epss", "epss_percentile", "epss_date"):
            assert findings[finding_id][field] is None


def test_enrich_epss_missing_file_raises(db, tmp_path):
    # Si el archivo EPSS no existe se lanza FileNotFoundError
    project_id = db.add_project("Auditoría", "10.0.0.0/24")
    scan_id = db.add_scan(project_id, "completo")

    with pytest.raises(FileNotFoundError):
        enrich_epss(db, scan_id, path=tmp_path / "no_existe.csv.gz")
