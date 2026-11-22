"""Estado y actualización de las copias locales de las fuentes de inteligencia."""

import csv
import gzip
import json
from datetime import datetime
from pathlib import Path

from src.enrichment.epss import DEFAULT_EPSS_PATH, update_epss
from src.enrichment.exploitdb import DEFAULT_CSV_PATH, update_exploitdb
from src.enrichment.kev import DEFAULT_KEV_PATH, update_kev

# Una copia local con más de estos días se considera desactualizada
STALE_DAYS = 7

# Fuentes de datos: nombre, qué aporta a ORCA y archivo de la copia local
SOURCES = {
    "exploit-db": {
        "name": "Exploit-DB",
        "description": "Exploits públicos de cada CVE: indica si hay código listo para atacarla.",
        "filename": DEFAULT_CSV_PATH.name,
        "default_path": DEFAULT_CSV_PATH,
        "update": update_exploitdb,
    },
    "kev": {
        "name": "KEV",
        "description": "Catálogo de CISA de vulnerabilidades explotadas activamente (y su uso en ransomware).",
        "filename": DEFAULT_KEV_PATH.name,
        "default_path": DEFAULT_KEV_PATH,
        "update": update_kev,
    },
    "epss": {
        "name": "EPSS",
        "description": "Probabilidad de que cada CVE se explote en los próximos 30 días (FIRST).",
        "filename": DEFAULT_EPSS_PATH.name,
        "default_path": DEFAULT_EPSS_PATH,
        "update": update_epss,
    },
}


def source_path(key, data_dir=None):
    # Ruta de la copia local de una fuente: la de por defecto o el mismo nombre en data_dir
    source = SOURCES[key]
    if data_dir is None:
        return source["default_path"]
    return Path(data_dir) / source["filename"]


def _kev_details(path):
    # Versión, fecha de publicación y número de entradas del catálogo KEV
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    return {
        "catalog_version": data.get("catalogVersion"),
        "date_released": data.get("dateReleased"),
        "count": data.get("count"),
    }


def _epss_details(path):
    # model_version y score_date (solo la fecha) de la línea de comentario del EPSS
    with gzip.open(path, "rt", encoding="utf-8") as f:
        first_line = f.readline()
    details = {"model_version": None, "score_date": None}
    if first_line.startswith("#"):
        for part in first_line.lstrip("#").strip().split(","):
            key, _, value = part.partition(":")
            key, value = key.strip(), value.strip()
            if key == "model_version":
                details["model_version"] = value or None
            elif key == "score_date":
                details["score_date"] = value[:10] or None
    return details


def _exploitdb_details(path):
    # Número de exploits (filas) del CSV de Exploit-DB
    with open(path, newline="", encoding="utf-8", errors="replace") as f:
        return {"exploit_count": sum(1 for _ in csv.DictReader(f))}


DETAIL_READERS = {
    "exploit-db": _exploitdb_details,
    "kev": _kev_details,
    "epss": _epss_details,
}


def get_sources_status(data_dir=None, with_details=True, now=None):
    # Estado de cada fuente (en el orden de SOURCES). Un archivo ilegible no hace fallar:
    # se indica en details["error"]. with_details=False evita leer los archivos.
    now = now or datetime.now()
    statuses = []
    for key, source in SOURCES.items():
        path = source_path(key, data_dir)
        status = {
            "key": key,
            "name": source["name"],
            "description": source["description"],
            "filename": source["filename"],
            "path": str(path),
            "exists": path.is_file(),
            "downloaded_at": None,
            "size": None,
            "age_days": None,
            "stale": True,
            "details": {},
        }
        if status["exists"]:
            stat = path.stat()
            downloaded_at = datetime.fromtimestamp(stat.st_mtime)
            age_seconds = max(0.0, (now - downloaded_at).total_seconds())
            status["downloaded_at"] = downloaded_at
            status["size"] = stat.st_size
            status["age_days"] = int(age_seconds // 86400)
            status["stale"] = age_seconds > STALE_DAYS * 86400
            if with_details:
                try:
                    status["details"] = DETAIL_READERS[key](path)
                except Exception as error:  # noqa: BLE001 - un archivo corrupto no debe romper la pantalla
                    status["details"] = {
                        "error": f"No se ha podido leer el archivo ({type(error).__name__}: {error})"
                    }
        statuses.append(status)
    return statuses


def update_source(key, data_dir=None):
    # Descarga la copia local de una fuente; devuelve la ruta. Clave desconocida -> ValueError
    if key not in SOURCES:
        raise ValueError(f"Fuente de datos desconocida: {key!r}.")
    return SOURCES[key]["update"](source_path(key, data_dir))
