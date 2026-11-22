"""Lectura de las CVE que devuelve el script NSE "vulners" de Nmap."""

SOURCE = "nmap-vulners"


def _to_float(value):
    # Convierte la puntuación CVSS a float, o None si falta o no es válida
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def parse_vulners(script_element):
    # Devuelve [{cve_id, cvss, cpe}] solo con las entradas de tipo "cve", sin repetir CVE
    results = []
    seen = set()

    # Cada <table key="cpe:..."> agrupa las vulnerabilidades de un CPE
    for cpe_table in script_element.findall("table"):
        cpe = cpe_table.get("key")

        for entry in cpe_table.findall("table"):
            elems = {elem.get("key"): elem.text for elem in entry.findall("elem")}

            # Se ignoran exploits, mend, cnvd, github, etc.
            if elems.get("type") != "cve":
                continue

            cve_id = elems.get("id")
            if not cve_id or cve_id in seen:
                continue
            seen.add(cve_id)

            results.append({
                "cve_id": cve_id,
                "cvss": _to_float(elems.get("cvss")),
                "cpe": cpe,
            })

    return results


def cvss_to_severity(cvss):
    # Traduce la puntuación CVSS v3 a la escala de severidad de src/rules/findings.py
    if cvss is None:
        return "info"
    if cvss >= 9.0:
        return "critical"
    if cvss >= 7.0:
        return "high"
    if cvss >= 4.0:
        return "medium"
    if cvss >= 0.1:
        return "low"
    return "info"
