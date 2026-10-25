from dataclasses import dataclass
from typing import Optional


# Proyecto de auditoría: agrupa todos los hosts analizados sobre un objetivo.
@dataclass
class Project:
    name: str
    target: str
    id: Optional[int] = None
    description: Optional[str] = None
    created_at: Optional[str] = None


# Equipo descubierto dentro de un proyecto (identificado por su IP).
@dataclass
class Host:
    project_id: int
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
    created_at: Optional[str] = None
