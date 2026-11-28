"""Capa de acceso a la base de datos SQLite de ORCA."""

import sqlite3
from pathlib import Path

# Ruta al esquema, relativa a la ubicación de este archivo
SCHEMA_PATH = Path(__file__).resolve().parent / "schema.sql"

# Columnas añadidas después de crear la BD: (tabla, columna, tipo). init_db las añade
# a las bases de datos antiguas si les faltan, sin tocar los datos existentes.
MIGRATIONS = [
    ("scan", "scanned_ports", "TEXT"),
]


class Database:
    def __init__(self, db_path):
        # Abre la conexión y permite acceder a las columnas por nombre
        self.conn = sqlite3.connect(db_path)
        self.conn.row_factory = sqlite3.Row
        # SQLite solo aplica las claves foráneas si se activan en cada conexión
        self.conn.execute("PRAGMA foreign_keys = ON")

    def init_db(self):
        # Crea las tablas a partir de schema.sql. Como usa CREATE ... IF NOT EXISTS, las
        # tablas nuevas (p. ej. ai_suggestion) también se crean en las BD antiguas.
        with open(SCHEMA_PATH, encoding="utf-8") as f:
            self.conn.executescript(f.read())
        self.conn.commit()
        self._migrate()

    def _migrate(self):
        # CREATE TABLE IF NOT EXISTS no añade columnas a una tabla que ya existe:
        # en las BD antiguas se añaden aquí las que falten (quedan a NULL)
        for table, column, column_type in MIGRATIONS:
            columns = {row["name"] for row in self.conn.execute(f"PRAGMA table_info({table})")}
            if column not in columns:
                # Nombres fijos de MIGRATIONS (nunca datos externos): no hay inyección
                self.conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {column_type}")
        self.conn.commit()

    def close(self):
        self.conn.close()

    def _insert(self, query, params):
        # Ejecuta una inserción parametrizada, confirma y devuelve el id creado
        cursor = self.conn.execute(query, params)
        self.conn.commit()
        return cursor.lastrowid

    def _fetch_all(self, query, params=()):
        # Ejecuta una consulta parametrizada y devuelve todas las filas
        return self.conn.execute(query, params).fetchall()

    # --- Inserciones ---

    def add_project(self, name, target, description=None):
        return self._insert(
            "INSERT INTO project (name, target, description) VALUES (?, ?, ?)",
            (name, target, description),
        )

    def add_scan(self, project_id, type, nmap_args=None, scanned_ports=None):
        return self._insert(
            "INSERT INTO scan (project_id, type, nmap_args, scanned_ports) VALUES (?, ?, ?, ?)",
            (project_id, type, nmap_args, scanned_ports),
        )

    def add_host(self, scan_id, ip, hostname=None, mac=None, os=None,
                 status=None, source=None):
        return self._insert(
            "INSERT INTO host (scan_id, ip, hostname, mac, os, status, source) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (scan_id, ip, hostname, mac, os, status, source),
        )

    def add_port(self, host_id, number, protocol=None, state=None, source=None):
        return self._insert(
            "INSERT INTO port (host_id, number, protocol, state, source) "
            "VALUES (?, ?, ?, ?, ?)",
            (host_id, number, protocol, state, source),
        )

    def add_service(self, port_id, name=None, product=None, version=None,
                    extrainfo=None, source=None):
        return self._insert(
            "INSERT INTO service (port_id, name, product, version, extrainfo, source) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (port_id, name, product, version, extrainfo, source),
        )

    def add_finding(self, host_id, service_id=None, title=None, description=None,
                    severity=None, source=None, cve_id=None, cvss=None):
        return self._insert(
            "INSERT INTO finding (host_id, service_id, title, description, severity, "
            "source, cve_id, cvss) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (host_id, service_id, title, description, severity, source, cve_id, cvss),
        )

    def add_exploit(self, finding_id, edb_id, title=None, type=None, platform=None,
                    port=None, verified=None, date_published=None, url=None,
                    source=None):
        # Inserta el exploit; si ya existe (mismo finding_id y edb_id) no hace nada.
        # Devuelve True si ha insertado y False si ya existía.
        cursor = self.conn.execute(
            "INSERT INTO exploit (finding_id, edb_id, title, type, platform, port, "
            "verified, date_published, url, source) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT (finding_id, edb_id) DO NOTHING",
            (finding_id, edb_id, title, type, platform, port, verified,
             date_published, url, source),
        )
        self.conn.commit()
        return cursor.rowcount == 1

    def add_ai_suggestion(self, kind, model, content, finding_id=None, scan_id=None):
        # kind 'cve' (con finding_id) o 'scan' (con scan_id); lo comprueba el CHECK
        return self._insert(
            "INSERT INTO ai_suggestion (finding_id, scan_id, kind, model, content) "
            "VALUES (?, ?, ?, ?, ?)",
            (finding_id, scan_id, kind, model, content),
        )

    # --- Actualizaciones ---

    def update_finding_kev(self, finding_id, kev, date_added=None, ransomware=None,
                           name=None, description=None):
        self.conn.execute(
            "UPDATE finding SET kev = ?, kev_date_added = ?, kev_ransomware = ?, "
            "kev_name = ?, kev_description = ? WHERE id = ?",
            (kev, date_added, ransomware, name, description, finding_id),
        )
        self.conn.commit()

    def update_finding_epss(self, finding_id, epss, percentile, epss_date=None):
        self.conn.execute(
            "UPDATE finding SET epss = ?, epss_percentile = ?, epss_date = ? "
            "WHERE id = ?",
            (epss, percentile, epss_date, finding_id),
        )
        self.conn.commit()

    def set_finding_status(self, finding_id, status, notes=None):
        # Cambia el estado del finding; si notes es None, conserva las notas que hubiera.
        # Un estado no válido lo rechaza el CHECK del schema (sqlite3.IntegrityError).
        if notes is None:
            self.conn.execute(
                "UPDATE finding SET status = ? WHERE id = ?", (status, finding_id)
            )
        else:
            self.conn.execute(
                "UPDATE finding SET status = ?, notes = ? WHERE id = ?",
                (status, notes, finding_id),
            )
        self.conn.commit()

    def update_finding_review(self, finding_id, status, notes):
        # Guarda SIEMPRE estado y notas; notas vacías o solo con espacios -> NULL
        # (así el auditor puede borrarlas). Un estado no válido lo rechaza el CHECK.
        if notes is not None and not notes.strip():
            notes = None
        self.conn.execute(
            "UPDATE finding SET status = ?, notes = ? WHERE id = ?",
            (status, notes, finding_id),
        )
        self.conn.commit()

    # --- Consultas ---

    def get_projects(self):
        return self._fetch_all("SELECT * FROM project")

    def get_scans(self, project_id):
        # Del más antiguo al más reciente; el id desempata escaneos del mismo segundo
        return self._fetch_all(
            "SELECT * FROM scan WHERE project_id = ? ORDER BY created_at, id",
            (project_id,),
        )

    def get_scan(self, scan_id):
        # Un escaneo por su id, o None si no existe
        return self.conn.execute("SELECT * FROM scan WHERE id = ?", (scan_id,)).fetchone()

    def get_hosts(self, scan_id):
        return self._fetch_all("SELECT * FROM host WHERE scan_id = ?", (scan_id,))

    def get_ports(self, host_id):
        return self._fetch_all("SELECT * FROM port WHERE host_id = ?", (host_id,))

    def get_services(self, port_id):
        return self._fetch_all("SELECT * FROM service WHERE port_id = ?", (port_id,))

    def get_service(self, service_id):
        # Un servicio por su id, o None si no existe
        return self.conn.execute(
            "SELECT * FROM service WHERE id = ?", (service_id,)
        ).fetchone()

    def get_latest_ai_suggestion(self, finding_id=None, scan_id=None):
        # Sugerencia de la IA más reciente del finding (kind 'cve') o, si se pasa
        # scan_id, del escaneo (kind 'scan'); None si no hay.
        # El id desempata las generadas en el mismo segundo.
        if scan_id is not None:
            return self.conn.execute(
                "SELECT * FROM ai_suggestion WHERE kind = 'scan' AND scan_id = ? "
                "ORDER BY created_at DESC, id DESC LIMIT 1",
                (scan_id,),
            ).fetchone()
        return self.conn.execute(
            "SELECT * FROM ai_suggestion WHERE kind = 'cve' AND finding_id = ? "
            "ORDER BY created_at DESC, id DESC LIMIT 1",
            (finding_id,),
        ).fetchone()

    def get_findings(self, host_id):
        return self._fetch_all("SELECT * FROM finding WHERE host_id = ?", (host_id,))

    def get_exploits(self, finding_id):
        return self._fetch_all(
            "SELECT * FROM exploit WHERE finding_id = ?", (finding_id,)
        )

    def get_cve_findings(self, scan_id):
        # Findings con CVE de los hosts del escaneo indicado
        return self._fetch_all(
            "SELECT finding.* FROM finding "
            "JOIN host ON finding.host_id = host.id "
            "WHERE host.scan_id = ? AND finding.cve_id IS NOT NULL "
            "ORDER BY finding.id",
            (scan_id,),
        )

    def get_rule_findings_detail(self, scan_id):
        # Findings sin CVE (reglas propias) del escaneo con su host, puerto y servicio
        return self._fetch_all(
            "SELECT finding.*, host.ip AS ip, "
            "port.number AS port_number, port.protocol AS port_protocol, "
            "service.name AS service_name "
            "FROM finding "
            "JOIN host ON finding.host_id = host.id "
            "LEFT JOIN service ON finding.service_id = service.id "
            "LEFT JOIN port ON service.port_id = port.id "
            "WHERE host.scan_id = ? AND finding.cve_id IS NULL "
            "ORDER BY finding.id",
            (scan_id,),
        )

    def get_cve_findings_detail(self, scan_id):
        # Findings con CVE del escaneo con los datos de su host, puerto y servicio
        return self._fetch_all(
            "SELECT finding.*, host.ip AS ip, "
            "port.number AS port_number, port.protocol AS port_protocol, "
            "service.name AS service_name, service.product AS service_product, "
            "service.version AS service_version "
            "FROM finding "
            "JOIN host ON finding.host_id = host.id "
            "LEFT JOIN service ON finding.service_id = service.id "
            "LEFT JOIN port ON service.port_id = port.id "
            "WHERE host.scan_id = ? AND finding.cve_id IS NOT NULL "
            "ORDER BY finding.id",
            (scan_id,),
        )
