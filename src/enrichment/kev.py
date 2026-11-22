"""Enriquecimiento de findings con el catálogo KEV de CISA."""

import json
from pathlib import Path

from src.enrichment.download import download_file

KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)

# El JSON se guarda en la carpeta del usuario, fuera del repositorio
DEFAULT_KEV_PATH = Path.home() / ".orca" / "data" / "kev.json"


def update_kev(path=DEFAULT_KEV_PATH):
    # Descarga el catálogo KEV y lo deja en path; devuelve la ruta
    return download_file(KEV_URL, path)


def load_kev(path):
    # Devuelve {cveID: {date_added, ransomware, name, description}}; el resto se ignora
    with open(path, encoding="utf-8") as f:
        data = json.load(f)

    kev = {}
    for vuln in data.get("vulnerabilities", []):
        cve_id = vuln.get("cveID")
        if not cve_id:
            continue
        kev[cve_id] = {
            "date_added": vuln.get("dateAdded"),
            "ransomware": vuln.get("knownRansomwareCampaignUse"),
            "name": vuln.get("vulnerabilityName"),
            "description": vuln.get("shortDescription"),
        }
    return kev


def enrich_kev(db, scan_id, path=DEFAULT_KEV_PATH):
    # Marca cada finding con CVE del escaneo como en KEV (1) o no (0); devuelve cuántos están
    if not Path(path).exists():
        raise FileNotFoundError(
            f"No existe el catálogo KEV en {path}. "
            "Ejecuta update_kev() para descargarlo."
        )

    # El catálogo se carga una sola vez para todos los findings
    kev = load_kev(path)

    in_kev = 0
    for finding in db.get_cve_findings(scan_id):
        entry = kev.get(finding["cve_id"])
        if entry is None:
            db.update_finding_kev(finding["id"], 0)
        else:
            db.update_finding_kev(finding["id"], 1, **entry)
            in_kev += 1

    return in_kev
