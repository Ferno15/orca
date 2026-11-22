"""Estado y notas del auditor por finding, y su herencia entre escaneos."""

# Estados posibles de un finding (los mismos que el CHECK de schema.sql)
STATUSES = ("pendiente", "verificado", "falso_positivo", "descartado")

# Estados que sacan un finding del ranking por defecto
DISMISSED_STATUSES = {"falso_positivo", "descartado"}


def _previous_scan_id(db, scan_id):
    # Escaneo inmediatamente anterior a scan_id en su proyecto (según get_scans), o None
    for project in db.get_projects():
        scan_ids = [scan["id"] for scan in db.get_scans(project["id"])]
        if scan_id in scan_ids:
            position = scan_ids.index(scan_id)
            return scan_ids[position - 1] if position > 0 else None
    return None


def _match_key(finding):
    # Clave para emparejar findings entre escaneos: (ip, puerto, protocolo, CVE)
    return (
        finding["ip"],
        finding["port_number"],
        finding["port_protocol"],
        finding["cve_id"],
    )


def carry_over_status(db, new_scan_id, previous_scan_id=None):
    # Copia estado y notas de los findings del escaneo anterior a los del nuevo;
    # devuelve cuántos findings ha actualizado
    if previous_scan_id is None:
        previous_scan_id = _previous_scan_id(db, new_scan_id)
        if previous_scan_id is None:
            return 0

    # Findings del escaneo anterior con algo que heredar (estado revisado o notas)
    previous = {}
    for finding in db.get_cve_findings_detail(previous_scan_id):
        if finding["status"] == "pendiente" and not finding["notes"]:
            continue
        # Si hay varios con la misma clave, se queda el primero (menor id)
        previous.setdefault(_match_key(finding), finding)

    updated = 0
    for finding in db.get_cve_findings_detail(new_scan_id):
        # Nunca se pisa lo que el auditor ya haya marcado en el escaneo nuevo
        if finding["status"] != "pendiente" or finding["notes"]:
            continue
        source = previous.get(_match_key(finding))
        if source is None:
            continue
        db.set_finding_status(finding["id"], source["status"], notes=source["notes"])
        updated += 1

    return updated
