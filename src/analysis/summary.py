"""Resumen del ranking agrupado por servicio."""

from src.analysis.ranking import rank_findings

# Severidades que se cuentan en cada servicio (las de src/rules/findings.py y vulners)
SEVERITIES = ("critical", "high", "medium", "low", "info")

# Tipos de exploit que cuentan como explotables en remoto
REMOTE_EXPLOIT_TYPES = {"remote", "webapps"}


def summarize_services(db, scan_id, include_dismissed=False):
    # Agrupa el ranking del escaneo por servicio; devuelve un resumen por servicio
    services = {}

    # El ranking ya viene ordenado: el primer finding de cada servicio es su top
    for item in rank_findings(db, scan_id, include_dismissed):
        service_id = item["service_id"]
        # Los findings sin servicio no se pueden agrupar por servicio
        if service_id is None:
            continue

        entry = services.get(service_id)
        if entry is None:
            entry = {
                "service_id": service_id,
                "ip": item["ip"],
                "port": item["port"],
                "protocol": item["protocol"],
                "service": item["service"],
                "product": item["product"],
                "version": item["version"],
                "cve_count": 0,
                "severity_counts": {severity: 0 for severity in SEVERITIES},
                "kev_count": 0,
                "exploit_count": 0,
                "remote_exploit_count": 0,
                "max_epss": None,
                "top": {
                    "cve_id": item["cve_id"],
                    "score": item["score"],
                    "summary": item["summary"],
                },
            }
            services[service_id] = entry

        entry["cve_count"] += 1
        if item["severity"] in entry["severity_counts"]:
            entry["severity_counts"][item["severity"]] += 1
        if item["kev"] == 1:
            entry["kev_count"] += 1
        if item["exploit_count"] > 0:
            entry["exploit_count"] += 1
        if item["best_exploit_type"] in REMOTE_EXPLOIT_TYPES:
            entry["remote_exploit_count"] += 1
        if item["epss"] is not None and (
            entry["max_epss"] is None or item["epss"] > entry["max_epss"]
        ):
            entry["max_epss"] = item["epss"]

    # top.score descendente; si empatan, puerto ascendente (y service_id para desempatar)
    return sorted(
        services.values(),
        key=lambda s: (-s["top"]["score"], s["port"], s["service_id"]),
    )
