import gzip
import json
import os
import shutil
import time
from pathlib import Path

import pytest

from src.enrichment.sources import get_sources_status, update_source

DATA_DIR = Path(__file__).resolve().parent / "data"

# Texto real del CSV de EPSS (recortado); el .gz se genera en el test
EPSS_TEXT = (
    "#model_version:v2026.06.15,score_date:2026-11-22T12:03:04Z\n"
    "cve,epss,percentile\n"
    "CVE-2021-40438,0.99999,0.99997\n"
)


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


def _by_key(statuses):
    # Estados indexados por clave de fuente
    return {status["key"]: status for status in statuses}


def test_status_with_empty_data_dir(tmp_path):
    # Sin copias locales, las tres fuentes faltan y están desactualizadas
    statuses = get_sources_status(tmp_path)

    assert [s["key"] for s in statuses] == ["exploit-db", "kev", "epss"]
    for status in statuses:
        assert status["exists"] is False
        assert status["stale"] is True


def test_status_with_test_sources(full_data_dir):
    # Con las fuentes de prueba: detalles de KEV, EPSS y Exploit-DB y ninguna desactualizada
    statuses = _by_key(get_sources_status(full_data_dir))

    kev_sample = json.loads((DATA_DIR / "kev_sample.json").read_text(encoding="utf-8"))
    assert statuses["kev"]["details"]["catalog_version"] == kev_sample["catalogVersion"]
    assert statuses["kev"]["details"]["count"] == kev_sample["count"]

    assert statuses["epss"]["details"]["score_date"] == "2026-11-22"
    assert statuses["epss"]["details"]["model_version"] == "v2026.06.15"

    with open(DATA_DIR / "exploitdb_sample.csv", encoding="utf-8") as f:
        rows = len(f.read().strip().splitlines()) - 1  # sin la cabecera
    assert statuses["exploit-db"]["details"]["exploit_count"] == rows

    for status in statuses.values():
        assert status["exists"] is True
        assert status["stale"] is False
        assert status["age_days"] == 0
        assert status["size"] > 0


def test_old_source_is_stale(full_data_dir):
    # Una copia con fecha de modificación de hace 10 días sale desactualizada
    ten_days_ago = time.time() - 10 * 86400
    os.utime(full_data_dir / "kev.json", (ten_days_ago, ten_days_ago))

    statuses = _by_key(get_sources_status(full_data_dir))

    assert statuses["kev"]["stale"] is True
    assert statuses["kev"]["age_days"] == 10
    assert statuses["epss"]["stale"] is False


def test_corrupt_source_does_not_fail(full_data_dir):
    # Un archivo corrupto no hace fallar: el error aparece en los detalles
    (full_data_dir / "kev.json").write_text("esto no es JSON", encoding="utf-8")
    (full_data_dir / "epss.csv.gz").write_bytes(b"esto no es gzip")

    statuses = _by_key(get_sources_status(full_data_dir))

    assert "error" in statuses["kev"]["details"]
    assert "error" in statuses["epss"]["details"]
    assert statuses["exploit-db"]["details"]["exploit_count"] > 0


def test_update_source_unknown_key(tmp_path):
    # Una clave que no está en SOURCES -> ValueError (sin descargar nada)
    with pytest.raises(ValueError):
        update_source("nvd", tmp_path)
