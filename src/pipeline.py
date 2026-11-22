"""Procesado completo de un XML de Nmap: parser, reglas, enriquecimiento y estados."""

from pathlib import Path

from src.analysis.status import carry_over_status
from src.enrichment.epss import DEFAULT_EPSS_PATH, enrich_epss
from src.enrichment.exploitdb import DEFAULT_CSV_PATH, enrich_exploits
from src.enrichment.kev import DEFAULT_KEV_PATH, enrich_kev
from src.parsers.nmap import parse_nmap_xml
from src.rules.findings import generate_findings


def _source_path(default_path, data_dir):
    # Ruta de una fuente: la de por defecto, o el mismo nombre de archivo dentro de data_dir
    if data_dir is None:
        return default_path
    return Path(data_dir) / default_path.name


def refresh_scan_intelligence(db, scan_id, data_dir=None):
    # Vuelve a consultar Exploit-DB, KEV y EPSS para un escaneo ya guardado (sin reglas
    # ni herencia de estados). Devuelve qué ha cambiado y qué fuentes faltaban.
    def snapshot():
        # Estado de KEV y EPSS de cada finding con CVE del escaneo
        return {
            finding["id"]: {
                "cve_id": finding["cve_id"],
                "kev": finding["kev"],
                "epss": (finding["epss"], finding["epss_percentile"], finding["epss_date"]),
            }
            for finding in db.get_cve_findings(scan_id)
        }

    before = snapshot()

    new_exploits = 0
    missing_sources = []
    sources = [
        ("exploit-db", enrich_exploits, DEFAULT_CSV_PATH),
        ("kev", enrich_kev, DEFAULT_KEV_PATH),
        ("epss", enrich_epss, DEFAULT_EPSS_PATH),
    ]
    for name, enrich, default_path in sources:
        try:
            result = enrich(db, scan_id, _source_path(default_path, data_dir))
        except FileNotFoundError:
            missing_sources.append(name)
            continue
        if name == "exploit-db":
            new_exploits = result

    after = snapshot()
    kev_before = {item["cve_id"] for item in before.values() if item["kev"] == 1}
    kev_after = {item["cve_id"] for item in after.values() if item["kev"] == 1}
    epss_updated = sum(
        1 for finding_id, item in after.items()
        if finding_id in before and item["epss"] != before[finding_id]["epss"]
    )

    return {
        "new_kev": sorted(kev_after - kev_before),
        "new_exploits": new_exploits,
        "epss_updated": epss_updated,
        "missing_sources": missing_sources,
    }


def process_scan_xml(db, project_id, xml_path, scan_type, data_dir=None):
    # Guarda el escaneo, genera y enriquece sus findings y hereda los estados del anterior
    scan_id = parse_nmap_xml(xml_path, db, project_id, scan_type=scan_type)
    generate_findings(db, scan_id)

    # Si falta la copia local de una fuente, se apunta y se sigue con las demás
    sources = [
        ("exploit-db", enrich_exploits, DEFAULT_CSV_PATH),
        ("kev", enrich_kev, DEFAULT_KEV_PATH),
        ("epss", enrich_epss, DEFAULT_EPSS_PATH),
    ]
    missing_sources = []
    for name, enrich, default_path in sources:
        try:
            enrich(db, scan_id, _source_path(default_path, data_dir))
        except FileNotFoundError:
            missing_sources.append(name)

    carry_over_status(db, scan_id)

    return {
        "scan_id": scan_id,
        "cve_count": len(db.get_cve_findings(scan_id)),
        "missing_sources": missing_sources,
    }
