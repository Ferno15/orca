"""Enriquecimiento de findings con las puntuaciones EPSS de FIRST."""

import csv
import gzip
import itertools
from pathlib import Path

from src.enrichment.download import download_file

# Redirige (302) al archivo del día; urllib sigue la redirección solo
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"

# Se guarda comprimido en la carpeta del usuario, fuera del repositorio
DEFAULT_EPSS_PATH = Path.home() / ".orca" / "data" / "epss.csv.gz"


def update_epss(path=DEFAULT_EPSS_PATH):
    # Descarga el CSV comprimido de EPSS y lo deja en path; devuelve la ruta
    return download_file(EPSS_URL, path)


def _parse_score_date(comment):
    # De "#model_version:...,score_date:2026-11-22T12:03:04Z" saca "2026-11-22"
    for part in comment.lstrip("#").strip().split(","):
        key, _, value = part.partition(":")
        if key.strip() == "score_date" and value.strip():
            return value.strip()[:10]
    return None


def load_epss(path, cves=None):
    # Devuelve (scores, score_date) con scores = {cve: (epss, percentile)}
    scores = {}
    score_date = None

    with gzip.open(path, "rt", encoding="utf-8", newline="") as f:
        first_line = f.readline()
        if first_line.startswith("#"):
            score_date = _parse_score_date(first_line)
            lines = f
        else:
            # Sin comentario: la primera línea ya es la cabecera
            lines = itertools.chain([first_line], f)

        for row in csv.DictReader(lines):
            cve = row["cve"]
            # Con un conjunto de CVE se guardan solo esas (el archivo real es muy grande)
            if cves is not None and cve not in cves:
                continue
            scores[cve] = (float(row["epss"]), float(row["percentile"]))

    return scores, score_date


def enrich_epss(db, scan_id, path=DEFAULT_EPSS_PATH):
    # Guarda EPSS en los findings con CVE del escaneo; devuelve cuántos ha actualizado
    if not Path(path).exists():
        raise FileNotFoundError(
            f"No existe el archivo de EPSS en {path}. "
            "Ejecuta update_epss() para descargarlo."
        )

    findings = db.get_cve_findings(scan_id)
    # Solo se cargan las CVE de este escaneo
    scores, score_date = load_epss(path, cves={f["cve_id"] for f in findings})

    updated = 0
    for finding in findings:
        score = scores.get(finding["cve_id"])
        if score is None:
            # La CVE no está en el archivo: se deja como está (NULL)
            continue
        epss, percentile = score
        db.update_finding_epss(finding["id"], epss, percentile, epss_date=score_date)
        updated += 1

    return updated
