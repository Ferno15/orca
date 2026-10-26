"""Motor de reglas que genera hallazgos a partir de los servicios guardados."""

SOURCE = "orca-rules"

# Reglas: nombre de servicio (en minúsculas) -> severidad y título del hallazgo
RULES = {
    "telnet": {"severity": "high", "title": "Servicio Telnet expuesto"},
    "ftp": {"severity": "medium", "title": "Servicio FTP expuesto"},
    "http": {"severity": "info", "title": "Servicio HTTP sin cifrar"},
    "pop3": {"severity": "medium", "title": "Servicio POP3 expuesto"},
    "imap": {"severity": "medium", "title": "Servicio IMAP expuesto"},
    "smtp": {"severity": "low", "title": "Servicio SMTP expuesto"},
    "mysql": {"severity": "high", "title": "Base de datos MySQL expuesta"},
    "postgresql": {"severity": "high", "title": "Base de datos PostgreSQL expuesta"},
    "mongodb": {"severity": "high", "title": "Base de datos MongoDB expuesta"},
    "redis": {"severity": "critical", "title": "Servicio Redis expuesto"},
    "mssql": {"severity": "high", "title": "Base de datos MSSQL expuesta"},
    "vnc": {"severity": "medium", "title": "Escritorio remoto VNC expuesto"},
    "rdp": {"severity": "medium", "title": "Escritorio remoto RDP expuesto"},
}

# Respaldo: número de puerto conocido -> nombre de servicio de RULES
PORT_FALLBACK = {
    23: "telnet",
    21: "ftp",
    80: "http",
    110: "pop3",
    143: "imap",
    25: "smtp",
    3306: "mysql",
    5432: "postgresql",
    27017: "mongodb",
    6379: "redis",
    1433: "mssql",
    5900: "vnc",
    3389: "rdp",
}

# Alias: nombre que usa Nmap (en minúsculas) -> clave de RULES
SERVICE_ALIASES = {
    "ms-sql-s": "mssql",
    "ms-wbt-server": "rdp",
}


def _match_rule(service, port):
    # Devuelve (nombre, regla) que aplica al servicio, o (None, None) si no hay
    name = service["name"]
    if name:
        # Coincidencia por nombre, sin distinguir mayúsculas
        name = name.lower()
        # Traduce los nombres alternativos de Nmap a la clave de RULES
        name = SERVICE_ALIASES.get(name, name)
    else:
        # Sin nombre: se usa el número de puerto como respaldo
        name = PORT_FALLBACK.get(port["number"])

    rule = RULES.get(name)
    return (name, rule) if rule else (None, None)


def generate_findings(db, project_id):
    # Recorre hosts, puertos y servicios del proyecto y crea un hallazgo por cada servicio inseguro
    created = 0
    seen_services = set()

    for host in db.get_hosts(project_id):
        for port in db.get_ports(host["id"]):
            for service in db.get_services(port["id"]):
                # Evita duplicados para un mismo servicio en esta ejecución
                if service["id"] in seen_services:
                    continue

                name, rule = _match_rule(service, port)
                if rule is None:
                    continue

                protocol = port["protocol"] or "?"
                db.add_finding(
                    host["id"],
                    service_id=service["id"],
                    title=rule["title"],
                    description=(
                        f"Servicio {name} detectado en el puerto "
                        f"{port['number']}/{protocol} del host {host['ip']}."
                    ),
                    severity=rule["severity"],
                    source=SOURCE,
                )
                seen_services.add(service["id"])
                created += 1

    return created
