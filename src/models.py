from dataclasses import dataclass
from typing import Optional


# Auditoría sobre un objetivo; agrupa sus escaneos.
@dataclass
class Project:
    name: str
    target: str
    id: Optional[int] = None
    description: Optional[str] = None
    created_at: Optional[str] = None


# Escaneo de un proyecto: cada ejecución de Nmap guarda su propia "foto" de hosts.
@dataclass
class Scan:
    project_id: int
    type: str
    id: Optional[int] = None
    nmap_args: Optional[str] = None
    created_at: Optional[str] = None


# Equipo descubierto en un escaneo (identificado por su IP).
@dataclass
class Host:
    scan_id: int
    ip: str
    id: Optional[int] = None
    hostname: Optional[str] = None
    mac: Optional[str] = None
    os: Optional[str] = None
    status: Optional[str] = None
    source: Optional[str] = None
    created_at: Optional[str] = None


# Puerto de red detectado en un host.
@dataclass
class Port:
    host_id: int
    number: int
    id: Optional[int] = None
    protocol: Optional[str] = None
    state: Optional[str] = None
    source: Optional[str] = None
    created_at: Optional[str] = None


# Servicio que se ejecuta en un puerto (producto, versión, etc.).
@dataclass
class Service:
    port_id: int
    id: Optional[int] = None
    name: Optional[str] = None
    product: Optional[str] = None
    version: Optional[str] = None
    extrainfo: Optional[str] = None
    source: Optional[str] = None
    created_at: Optional[str] = None


# Hallazgo de seguridad asociado a un host y, opcionalmente, a un servicio.
@dataclass
class Finding:
    host_id: int
    id: Optional[int] = None
    service_id: Optional[int] = None
    title: Optional[str] = None
    description: Optional[str] = None
    severity: Optional[str] = None
    source: Optional[str] = None
    cve_id: Optional[str] = None
    cvss: Optional[float] = None
    # kev: None = no comprobado, 0 = comprobado y no está en KEV, 1 = está en KEV
    kev: Optional[int] = None
    kev_date_added: Optional[str] = None
    kev_ransomware: Optional[str] = None
    kev_name: Optional[str] = None
    kev_description: Optional[str] = None
    epss: Optional[float] = None
    epss_percentile: Optional[float] = None
    epss_date: Optional[str] = None
    status: str = "pendiente"
    notes: Optional[str] = None
    created_at: Optional[str] = None


# Exploit público (Exploit-DB) asociado a un finding con CVE.
@dataclass
class Exploit:
    finding_id: int
    edb_id: int
    id: Optional[int] = None
    title: Optional[str] = None
    type: Optional[str] = None
    platform: Optional[str] = None
    port: Optional[int] = None
    verified: Optional[int] = None
    date_published: Optional[str] = None
    url: Optional[str] = None
    source: Optional[str] = None
    created_at: Optional[str] = None
