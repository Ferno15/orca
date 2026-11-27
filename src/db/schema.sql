-- Esquema de base de datos de ORCA (SQLite)

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS project (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL,
    target      TEXT NOT NULL,
    description TEXT,
    created_at  DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS scan (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id  INTEGER NOT NULL,
    type        TEXT NOT NULL CHECK (type IN ('completo', 'ligero')),
    nmap_args   TEXT,
    -- Puertos TCP que miró el escaneo (atributo services de <scaninfo>, formato de Nmap)
    scanned_ports TEXT,
    created_at  DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (project_id) REFERENCES project(id)
);

CREATE TABLE IF NOT EXISTS host (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id     INTEGER NOT NULL,
    ip          TEXT NOT NULL,
    hostname    TEXT,
    mac         TEXT,
    os          TEXT,
    status      TEXT,
    source      TEXT,
    created_at  DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (scan_id) REFERENCES scan(id)
);

CREATE TABLE IF NOT EXISTS port (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id     INTEGER NOT NULL,
    number      INTEGER NOT NULL,
    protocol    TEXT,
    state       TEXT,
    source      TEXT,
    created_at  DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (host_id) REFERENCES host(id)
);

CREATE TABLE IF NOT EXISTS service (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    port_id     INTEGER NOT NULL,
    name        TEXT,
    product     TEXT,
    version     TEXT,
    extrainfo   TEXT,
    source      TEXT,
    created_at  DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (port_id) REFERENCES port(id)
);

CREATE TABLE IF NOT EXISTS finding (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id     INTEGER NOT NULL,
    service_id  INTEGER,
    title       TEXT,
    description TEXT,
    severity    TEXT,
    source      TEXT,
    cve_id      TEXT,
    cvss        REAL,
    -- kev: NULL = no comprobado, 0 = comprobado y no está en KEV, 1 = está en KEV
    kev             INTEGER,
    kev_date_added  TEXT,
    kev_ransomware  TEXT,
    kev_name        TEXT,
    kev_description TEXT,
    epss            REAL,
    epss_percentile REAL,
    epss_date       TEXT,
    status          TEXT NOT NULL DEFAULT 'pendiente'
        CHECK (status IN ('pendiente', 'verificado', 'falso_positivo', 'descartado')),
    notes           TEXT,
    created_at  DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (host_id) REFERENCES host(id),
    FOREIGN KEY (service_id) REFERENCES service(id)
);

CREATE TABLE IF NOT EXISTS exploit (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id     INTEGER NOT NULL,
    edb_id         INTEGER NOT NULL,
    title          TEXT,
    type           TEXT,
    platform       TEXT,
    port           INTEGER,
    verified       INTEGER,
    date_published TEXT,
    url            TEXT,
    source         TEXT,
    created_at     DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (finding_id) REFERENCES finding(id),
    UNIQUE (finding_id, edb_id)
);

-- Sugerencias de la IA local. kind 'cve': de un finding (finding_id);
-- kind 'scan': de un escaneo entero (scan_id). Cada regeneración añade una fila.
CREATE TABLE IF NOT EXISTS ai_suggestion (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id  INTEGER,
    scan_id     INTEGER,
    kind        TEXT NOT NULL CHECK (kind IN ('cve', 'scan')),
    model       TEXT NOT NULL,
    content     TEXT NOT NULL,
    created_at  DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (finding_id) REFERENCES finding(id),
    FOREIGN KEY (scan_id) REFERENCES scan(id),
    CHECK ((kind = 'cve' AND finding_id IS NOT NULL)
           OR (kind = 'scan' AND scan_id IS NOT NULL))
);

CREATE INDEX IF NOT EXISTS idx_ai_suggestion_finding ON ai_suggestion (finding_id);
CREATE INDEX IF NOT EXISTS idx_ai_suggestion_scan ON ai_suggestion (scan_id);
