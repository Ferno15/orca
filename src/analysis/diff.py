"""Comparación entre dos escaneos de un mismo proyecto (diferencias entre sesiones)."""

import ipaddress


def parse_port_ranges(text):
    # "1,3-4,6-7" -> {1, 3, 4, 6, 7}; None, vacío o texto no válido -> None (rango desconocido)
    if not text or not text.strip():
        return None
    ports = set()
    try:
        for part in text.split(","):
            part = part.strip()
            if "-" in part:
                start, end = (int(value) for value in part.split("-", 1))
            else:
                start = end = int(part)
            if not 1 <= start <= end <= 65535:
                return None
            ports.update(range(start, end + 1))
    except ValueError:
        return None
    return ports


def _ip_key(ip):
    # Orden natural de IPs (10.0.0.2 antes que 10.0.0.10); lo que no sea IP, al final
    try:
        address = ipaddress.ip_address(ip)
        # IPv4 e IPv6 no se pueden comparar entre sí: se ordena por versión y número
        return (0, address.version, int(address), "")
    except ValueError:
        return (1, 0, 0, ip or "")


def _sort_key(item):
    # Orden de las listas: IP, puerto, protocolo y CVE
    return (_ip_key(item["ip"]), item["port"] if item["port"] is not None else -1,
            item["protocol"] or "", item.get("cve_id") or "")


def _scan_info(scan):
    return {"id": scan["id"], "created_at": scan["created_at"], "type": scan["type"]}


def _open_ports(db, scan_id):
    # {(ip, puerto, protocolo): datos del puerto abierto y su servicio}
    ports = {}
    for host in db.get_hosts(scan_id):
        for port in db.get_ports(host["id"]):
            if port["state"] != "open":
                continue
            services = db.get_services(port["id"])
            service = services[0] if services else None
            ports[(host["ip"], port["number"], port["protocol"])] = {
                "ip": host["ip"],
                "port": port["number"],
                "protocol": port["protocol"],
                "service": service["name"] if service else None,
                "product": service["product"] if service else None,
                "version": service["version"] if service else None,
            }
    return ports


def _cves(db, scan_id):
    # {(ip, puerto, protocolo, cve_id): datos de la CVE}. Sin mirar su estado: son hechos
    cves = {}
    for finding in db.get_cve_findings_detail(scan_id):
        key = (finding["ip"], finding["port_number"], finding["port_protocol"], finding["cve_id"])
        cves.setdefault(key, {
            "ip": finding["ip"],
            "port": finding["port_number"],
            "protocol": finding["port_protocol"],
            "cve_id": finding["cve_id"],
            "severity": finding["severity"],
            "cvss": finding["cvss"],
            "kev": finding["kev"],
            "service": finding["service_name"],
            "product": finding["service_product"],
        })
    return cves


def _plural(count, singular, plural):
    return singular if count == 1 else plural


def _summary(counts):
    # Texto corto: "+1 puerto · −12 CVE · +1 KEV" ("Sin cambios" si no hay nada)
    parts = []
    if counts["hosts_new"]:
        parts.append(f"+{counts['hosts_new']} {_plural(counts['hosts_new'], 'host', 'hosts')}")
    if counts["hosts_gone"]:
        parts.append(f"−{counts['hosts_gone']} {_plural(counts['hosts_gone'], 'host', 'hosts')}")
    if counts["ports_new"]:
        parts.append(f"+{counts['ports_new']} {_plural(counts['ports_new'], 'puerto', 'puertos')}")
    if counts["ports_gone"]:
        parts.append(f"−{counts['ports_gone']} {_plural(counts['ports_gone'], 'puerto', 'puertos')}")
    if counts["services_changed"]:
        parts.append(f"{counts['services_changed']} "
                     f"{_plural(counts['services_changed'], 'servicio cambiado', 'servicios cambiados')}")
    if counts["cves_new"]:
        parts.append(f"+{counts['cves_new']} CVE")
    if counts["cves_gone"]:
        parts.append(f"−{counts['cves_gone']} CVE")
    if counts["kev_new"]:
        parts.append(f"+{counts['kev_new']} KEV")
    return " · ".join(parts) if parts else "Sin cambios"


def compare_scans(db, new_scan_id, old_scan_id=None):
    # Diferencias entre dos escaneos del mismo proyecto. Sin old_scan_id se usa el
    # anterior del proyecto; si no lo hay, None. Escaneos de proyectos distintos -> ValueError
    new_scan = db.get_scan(new_scan_id)
    if new_scan is None:
        raise ValueError(f"No existe el escaneo {new_scan_id}.")

    if old_scan_id is None:
        scan_ids = [scan["id"] for scan in db.get_scans(new_scan["project_id"])]
        position = scan_ids.index(new_scan_id)
        if position == 0:
            return None
        old_scan_id = scan_ids[position - 1]

    old_scan = db.get_scan(old_scan_id)
    if old_scan is None:
        raise ValueError(f"No existe el escaneo {old_scan_id}.")
    if old_scan["project_id"] != new_scan["project_id"]:
        raise ValueError("Los dos escaneos deben ser del mismo proyecto.")

    # Puertos TCP que miró cada escaneo (None = rango desconocido)
    scanned = parse_port_ranges(new_scan["scanned_ports"])
    old_scanned = parse_port_ranges(old_scan["scanned_ports"])

    def checked(port, protocol):
        # True solo si consta que el escaneo nuevo miró ese puerto
        return scanned is not None and protocol == "tcp" and port in scanned

    def old_checked(port, protocol):
        # True solo si consta que el escaneo anterior miró ese puerto
        return old_scanned is not None and protocol == "tcp" and port in old_scanned

    old_ports, new_ports = _open_ports(db, old_scan_id), _open_ports(db, new_scan_id)
    old_cves, new_cves = _cves(db, old_scan_id), _cves(db, new_scan_id)
    old_hosts = {host["ip"] for host in db.get_hosts(old_scan_id)}
    new_hosts = {host["ip"] for host in db.get_hosts(new_scan_id)}

    # Un puerto solo es nuevo si el anterior lo miró y no estaba abierto; si no lo miró
    # (o su rango es desconocido), se ve por primera vez y no se sabe si es nuevo
    ports_new, ports_first_seen = [], []
    for key in new_ports.keys() - old_ports.keys():
        target = ports_new if old_checked(key[1], key[2]) else ports_first_seen
        target.append(new_ports[key])

    ports_gone, ports_unchecked = [], []
    for key in old_ports.keys() - new_ports.keys():
        target = ports_gone if checked(key[1], key[2]) else ports_unchecked
        target.append(old_ports[key])

    services_changed = []
    for key in old_ports.keys() & new_ports.keys():
        before, after = old_ports[key], new_ports[key]
        if (before["product"], before["version"]) != (after["product"], after["version"]):
            services_changed.append({
                "ip": after["ip"], "port": after["port"], "protocol": after["protocol"],
                "service": after["service"] or before["service"],
                "before": {"product": before["product"], "version": before["version"]},
                "after": {"product": after["product"], "version": after["version"]},
            })

    # Las CVE de puertos vistos por primera vez tampoco se pueden dar por nuevas
    cves_new, cves_first_seen = [], []
    for key in new_cves.keys() - old_cves.keys():
        port_known = key[:3] in old_ports or old_checked(key[1], key[2])
        (cves_new if port_known else cves_first_seen).append(new_cves[key])
    # Solo desaparecen las CVE de puertos que el escaneo nuevo miró
    cves_gone = [old_cves[key] for key in old_cves.keys() - new_cves.keys()
                 if checked(key[1], key[2])]
    kev_new = [new_cves[key] for key in old_cves.keys() & new_cves.keys()
               if new_cves[key]["kev"] == 1 and old_cves[key]["kev"] != 1]

    result = {
        "old_scan": _scan_info(old_scan),
        "new_scan": _scan_info(new_scan),
        "new_is_sentinel": new_scan["type"] == "ligero",
        "new_range_known": scanned is not None,
        "hosts_new": sorted(new_hosts - old_hosts, key=_ip_key),
        "hosts_gone": sorted(old_hosts - new_hosts, key=_ip_key),
        "ports_new": sorted(ports_new, key=_sort_key),
        "ports_first_seen": sorted(ports_first_seen, key=_sort_key),
        "ports_gone": sorted(ports_gone, key=_sort_key),
        "ports_unchecked": sorted(ports_unchecked, key=_sort_key),
        "services_changed": sorted(services_changed, key=_sort_key),
        "cves_new": sorted(cves_new, key=_sort_key),
        "cves_first_seen": sorted(cves_first_seen, key=_sort_key),
        "cves_gone": sorted(cves_gone, key=_sort_key),
        "kev_new": sorted(kev_new, key=_sort_key),
    }
    counts = {name: len(result[name]) for name in (
        "hosts_new", "hosts_gone", "ports_new", "ports_first_seen", "ports_gone",
        "ports_unchecked", "services_changed", "cves_new", "cves_first_seen", "cves_gone",
        "kev_new",
    )}
    # Lo que no se puede comparar (no comprobado o visto por primera vez) no es un cambio
    not_changes = {"ports_unchecked", "ports_first_seen", "cves_first_seen"}
    changes = sum(count for name, count in counts.items() if name not in not_changes)
    result["summary"] = {
        "counts": counts,
        "has_changes": changes > 0,
        "text": _summary(counts),
    }
    return result
