import gzip
import shutil
from pathlib import Path

import pytest

from src.db.database import Database
from src.pipeline import process_scan_xml

DATA_DIR = Path(__file__).resolve().parent / "data"
VULNERS_XML = DATA_DIR / "nmap_vulners_sample.xml"

# Texto real del CSV de EPSS (recortado); el .gz se genera en el test
EPSS_TEXT = (
    "#model_version:v2026.06.15,score_date:2026-11-22T12:03:04Z\n"
    "cve,epss,percentile\n"
    "CVE-2021-40438,0.99999,0.99997\n"
    "CVE-2018-15473,0.98675,0.99925\n"
    "CVE-2016-6210,0.89814,0.99795\n"
)


@pytest.fixture
def db():
    # Base de datos en memoria con las tablas ya creadas
    database = Database(":memory:")
    database.init_db()
    yield database
    database.close()


@pytest.fixture
def full_data_dir(tmp_path):
    # Carpeta de datos con las tres fuentes de prueba, con los nombres de las rutas por defecto
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    shutil.copy(DATA_DIR / "exploitdb_sample.csv", data_dir / "files_exploits.csv")
    shutil.copy(DATA_DIR / "kev_sample.json", data_dir / "kev.json")
    with gzip.open(data_dir / "epss.csv.gz", "wt", encoding="utf-8", newline="") as f:
        f.write(EPSS_TEXT)
    return data_dir


def test_process_scan_xml_with_all_sources(db, full_data_dir):
    # Con las tres fuentes no falta ninguna y se guardan las 4 CVE del XML
    project_id = db.add_project("Vulners", "10.0.0.5")

    result = process_scan_xml(db, project_id, VULNERS_XML, "completo", data_dir=full_data_dir)

    assert result["missing_sources"] == []
    assert result["cve_count"] == 4
    assert [scan["id"] for scan in db.get_scans(project_id)] == [result["scan_id"]]


def test_process_scan_xml_without_sources(db, tmp_path):
    # Sin fuentes no falla: las apunta todas y crea los findings igualmente
    project_id = db.add_project("Vulners", "10.0.0.5")
    empty_dir = tmp_path / "vacio"
    empty_dir.mkdir()

    result = process_scan_xml(db, project_id, VULNERS_XML, "completo", data_dir=empty_dir)

    assert result["missing_sources"] == ["exploit-db", "kev", "epss"]
    assert result["cve_count"] == 4

    host = db.get_hosts(result["scan_id"])[0]
    sources = {finding["source"] for finding in db.get_findings(host["id"])}
    # Findings de vulners y de las reglas propias (servicio http en el 80)
    assert sources == {"nmap-vulners", "orca-rules"}
