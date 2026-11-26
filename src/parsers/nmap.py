"""Parser de la salida XML de Nmap (-oX) para ORCA."""

import defusedxml.ElementTree as ET

from src.parsers.vulners import SOURCE as VULNERS_SOURCE
from src.parsers.vulners import cvss_to_severity, parse_vulners

SOURCE = "nmap"


def _get_address(host_el, addrtype):
    # Devuelve la dirección del tipo indicado (ipv4, mac...) o None si no existe
    for addr in host_el.findall("address"):
        if addr.get("addrtype") == addrtype:
            return addr.get("addr")
    return None


def _get_hostname(host_el):
    # Primer <hostname> dentro de <hostnames>, o None
    hostname_el = host_el.find("hostnames/hostname")
    return hostname_el.get("name") if hostname_el is not None else None


def _get_os(host_el):
    # Nombre del <osmatch> con mayor accuracy, o None si no hay ninguno
    matches = host_el.findall("os/osmatch")
    if not matches:
        return None
    best = max(matches, key=lambda m: int(m.get("accuracy") or 0))
    return best.get("name")


def _save_vulners(port_el, db, host_id, service_id, product, version):
    # Si el puerto tiene <script id="vulners">, inserta un finding por cada CVE
    script_el = port_el.find("script[@id='vulners']")
    if script_el is None:
        return

    for vuln in parse_vulners(script_el):
        cve_id = vuln["cve_id"]
        cvss = vuln["cvss"]
        db.add_finding(
            host_id,
            service_id=service_id,
            title=cve_id,
            description=(
                f"Producto: {product or 'desconocido'}. "
                f"Versión: {version or 'desconocida'}. "
                f"CPE: {vuln['cpe'] or 'desconocido'}. "
                f"CVSS: {cvss if cvss is not None else 'desconocido'}. "
                f"Más información: https://vulners.com/cve/{cve_id}"
            ),
            severity=cvss_to_severity(cvss),
            source=VULNERS_SOURCE,
            cve_id=cve_id,
            cvss=cvss,
        )


def _save_ports(host_el, db, host_id):
    # Inserta cada puerto del host y, si lo tiene, su servicio
    for port_el in host_el.findall("ports/port"):
        state_el = port_el.find("state")
        state = state_el.get("state") if state_el is not None else None

        port_id = db.add_port(
            host_id,
            int(port_el.get("portid")),
            protocol=port_el.get("protocol"),
            state=state,
            source=SOURCE,
        )

        service_el = port_el.find("service")
        if service_el is not None:
            product = service_el.get("product")
            version = service_el.get("version")
            service_id = db.add_service(
                port_id,
                name=service_el.get("name"),
                product=product,
                version=version,
                extrainfo=service_el.get("extrainfo"),
                source=SOURCE,
            )
            _save_vulners(port_el, db, host_id, service_id, product, version)


def parse_nmap_xml(xml_path, db, project_id, scan_type="completo"):
    # Crea un escaneo, guarda en él los hosts "up" del XML y devuelve el id del escaneo
    root = ET.parse(xml_path).getroot()

    # Puertos TCP que miró el escaneo: atributo services de <scaninfo protocol="tcp">
    scanned_ports = None
    for scaninfo_el in root.findall("scaninfo"):
        if scaninfo_el.get("protocol") == "tcp":
            scanned_ports = scaninfo_el.get("services")
            break

    # Los argumentos de Nmap vienen en el atributo "args" de <nmaprun>
    scan_id = db.add_scan(project_id, scan_type, nmap_args=root.get("args"),
                          scanned_ports=scanned_ports)

    for host_el in root.findall("host"):
        # Ignora por completo los hosts que no están "up"
        status_el = host_el.find("status")
        if status_el is None or status_el.get("state") != "up":
            continue

        # La columna ip es NOT NULL: sin dirección IPv4 no se puede guardar el host
        ip = _get_address(host_el, "ipv4")
        if ip is None:
            continue

        host_id = db.add_host(
            scan_id,
            ip,
            hostname=_get_hostname(host_el),
            mac=_get_address(host_el, "mac"),
            os=_get_os(host_el),
            status="up",
            source=SOURCE,
        )
        _save_ports(host_el, db, host_id)

    return scan_id
