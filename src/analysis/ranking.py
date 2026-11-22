"""Ranking de vectores de ataque: puntúa los findings con CVE de un escaneo."""

from decimal import ROUND_DOWN, Decimal

from src.analysis.status import DISMISSED_STATUSES

# --- Pesos (ajustables) ---

# Puntos según el tipo de exploit (en minúsculas); cualquier otro tipo o vacío = 0
EXPLOIT_TYPE_POINTS = {"remote": 35, "webapps": 35, "local": 20, "dos": 5}
# Bonus si algún exploit verificado (verified = 1) no es de DoS
VERIFIED_BONUS = 5
# Máximo del componente de exploit
EXPLOIT_MAX = 40
# Puntos si la CVE está en KEV, y bonus si además se ha usado en ransomware
KEV_POINTS = 20
RANSOMWARE_BONUS = 5
# Máximo de EPSS: puntos = epss * EPSS_MAX
EPSS_MAX = 20
# Máximo de CVSS: puntos = cvss / 10 * CVSS_MAX
CVSS_MAX = 15

# Puntuación máxima total
SCORE_MAX = 100

# Texto del resumen según el mejor tipo de exploit (en este orden de preferencia
# si dos tipos dan los mismos puntos)
EXPLOIT_LABELS = {
    "remote": "Exploit remoto público",
    "webapps": "Exploit web público",
    "local": "Exploit local público",
    "dos": "Solo exploit de DoS",
}


def _exploit_type(exploit):
    # Tipo del exploit en minúsculas ("" si va vacío)
    return (exploit["type"] or "").lower()


def _exploit_component(exploits):
    # Devuelve (puntos, mejor tipo o None, si se ha sumado el bonus de verificado)
    scored_types = {
        _exploit_type(e) for e in exploits
        if EXPLOIT_TYPE_POINTS.get(_exploit_type(e), 0) > 0
    }
    best_points = max((EXPLOIT_TYPE_POINTS[t] for t in scored_types), default=0)

    # Tipos empatados con la mejor puntuación
    candidates = [t for t in scored_types if EXPLOIT_TYPE_POINTS[t] == best_points]

    # El bonus solo cuenta si algún exploit verificado es de uno de esos tipos
    # (y no es de DoS), para que "(verificado)" se refiera al que da los puntos
    verified_types = {_exploit_type(e) for e in exploits if e["verified"] == 1}
    verified_candidates = [
        t for t in candidates if t != "dos" and t in verified_types
    ]
    verified = bool(verified_candidates)

    # Entre los empatados se prefiere uno verificado; después, el orden de EXPLOIT_LABELS
    order = list(EXPLOIT_LABELS)
    best_type = min(
        verified_candidates or candidates,
        key=lambda t: order.index(t) if t in order else len(order),
        default=None,
    )

    points = best_points + (VERIFIED_BONUS if verified else 0)
    return min(points, EXPLOIT_MAX), best_type, verified


def _truncate_percent(epss):
    # epss * 100 truncado (no redondeado) a 1 decimal: 0.99999 -> "99.9"
    value = (Decimal(repr(epss)) * 100).quantize(Decimal("0.1"), rounding=ROUND_DOWN)
    return f"{value:.1f}"


def score_finding(finding, exploits):
    # Función pura: puntúa un finding a partir de kev, epss, cvss y sus exploits
    reasons = []

    # Exploit: mejor tipo + bonus de verificado, sin pasar de EXPLOIT_MAX
    exploit_points, best_type, verified = _exploit_component(exploits)
    label = EXPLOIT_LABELS.get(best_type)
    if label is not None:
        reasons.append(label + (" (verificado)" if verified else ""))

    # KEV: puntos fijos + bonus si se ha usado en ransomware
    kev_points = 0
    if finding["kev"] == 1:
        kev_points = KEV_POINTS
        if finding["kev_ransomware"] == "Known":
            kev_points += RANSOMWARE_BONUS
            reasons.append("En KEV · usada en ransomware")
        else:
            reasons.append("En KEV")

    # EPSS: proporcional a la probabilidad
    epss = finding["epss"]
    epss_points = 0
    if epss is not None:
        epss_points = epss * EPSS_MAX
        reasons.append(f"EPSS {_truncate_percent(epss)} %")

    # CVSS: proporcional a la puntuación, limitada a 0-10
    cvss = finding["cvss"]
    cvss_points = 0
    if cvss is not None:
        cvss_points = min(max(cvss, 0), 10) / 10 * CVSS_MAX
        reasons.append(f"CVSS {cvss:.1f}")

    # El total se calcula con los valores sin redondear y se redondea al final
    total = exploit_points + kev_points + epss_points + cvss_points
    return {
        "score": round(float(min(total, SCORE_MAX)), 1),
        "breakdown": {
            "exploit": round(float(exploit_points), 1),
            "kev": round(float(kev_points), 1),
            "epss": round(float(epss_points), 1),
            "cvss": round(float(cvss_points), 1),
        },
        "summary": " · ".join(reasons),
    }


def _sort_key(item):
    # score desc; epss desc (None al final); cvss desc (None al final); finding_id asc
    epss = item["epss"]
    cvss = item["cvss"]
    return (
        -item["score"],
        epss is None, -(epss or 0),
        cvss is None, -(cvss or 0),
        item["finding_id"],
    )


def rank_findings(db, scan_id, include_dismissed=False):
    # Devuelve los findings con CVE del escaneo ordenados de más a menos prioritario;
    # por defecto deja fuera los falsos positivos y los descartados
    ranking = []
    for finding in db.get_cve_findings_detail(scan_id):
        if not include_dismissed and finding["status"] in DISMISSED_STATUSES:
            continue
        exploits = db.get_exploits(finding["id"])
        result = score_finding(finding, exploits)
        _, best_exploit_type, _ = _exploit_component(exploits)
        ranking.append({
            "finding_id": finding["id"],
            "service_id": finding["service_id"],
            "cve_id": finding["cve_id"],
            "ip": finding["ip"],
            "port": finding["port_number"],
            "protocol": finding["port_protocol"],
            "service": finding["service_name"],
            "product": finding["service_product"],
            "version": finding["service_version"],
            "cvss": finding["cvss"],
            "epss": finding["epss"],
            "kev": finding["kev"],
            "severity": finding["severity"],
            "status": finding["status"],
            "notes": finding["notes"],
            "exploit_count": len(exploits),
            "best_exploit_type": best_exploit_type,
            "score": result["score"],
            "breakdown": result["breakdown"],
            "summary": result["summary"],
        })

    ranking.sort(key=_sort_key)
    return ranking
