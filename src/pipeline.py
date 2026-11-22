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
