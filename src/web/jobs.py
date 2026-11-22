"""Escaneos en segundo plano: un hilo por escaneo y un registro en memoria."""

import threading
from datetime import datetime
from pathlib import Path

from src.db.database import Database
from src.pipeline import process_scan_xml
from src.scanning.nmap_runner import DEFAULT_TIMEOUT, NmapError, build_nmap_command, run_nmap

# Carpeta por defecto de los XML de Nmap (la evidencia de cada escaneo)
DEFAULT_SCANS_DIR = Path.home() / ".orca" / "scans"


class ScanInProgressError(RuntimeError):
    """Ya hay un escaneo en curso para ese proyecto."""


def _xml_path(scans_dir, project_id):
    # <scans_dir>/<project_id>/AAAAMMDD-HHMMSS.xml (crea las carpetas)
    folder = Path(scans_dir) / str(project_id)
    folder.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    path = folder / f"{stamp}.xml"
    # Si ya existe uno de ese mismo segundo, se añade un sufijo para no sobrescribirlo
    suffix = 2
    while path.exists():
        path = folder / f"{stamp}-{suffix}.xml"
        suffix += 1
    return path


class ScanJobs:
    """Registro en memoria del estado del escaneo de cada proyecto."""

    def __init__(self):
        self._lock = threading.Lock()
        self._jobs = {}

    def get(self, project_id):
        # Copia del estado del último escaneo del proyecto, o None
        with self._lock:
            job = self._jobs.get(project_id)
            return dict(job) if job else None

    def is_running(self, project_id):
        job = self.get(project_id)
        return job is not None and job["status"] == "running"

    def _update(self, project_id, **fields):
        with self._lock:
            self._jobs[project_id].update(fields)

    def start_scan(self, project_id, target, level, db_path, ports=None,
                   all_ports=False, data_dir=None, scans_dir=None, runner=None,
                   timeout=DEFAULT_TIMEOUT):
        # Lanza el escaneo en un hilo; si ya hay uno en curso, ScanInProgressError
        with self._lock:
            current = self._jobs.get(project_id)
            if current is not None and current["status"] == "running":
                raise ScanInProgressError("Ya hay un escaneo en curso para este proyecto.")
            self._jobs[project_id] = {
                "status": "running",
                "level": level,
                "started_at": datetime.now(),
                "finished_at": None,
                "message": None,
                "scan_id": None,
                "cve_count": None,
                "missing_sources": [],
                "xml_path": None,
            }

        thread = threading.Thread(
            target=self._run,
            args=(project_id, target, level, db_path, ports, all_ports, data_dir,
                  scans_dir or DEFAULT_SCANS_DIR, runner or run_nmap, timeout),
            name=f"orca-scan-{project_id}",
            daemon=True,
        )
        thread.start()
        return thread

    def _run(self, project_id, target, level, db_path, ports, all_ports, data_dir,
             scans_dir, runner, timeout):
        # Cuerpo del hilo: Nmap -> process_scan_xml. El XML nunca se borra.
        try:
            xml_path = _xml_path(scans_dir, project_id)
            self._update(project_id, xml_path=str(xml_path))

            cmd = build_nmap_command(target, level, xml_path, ports=ports,
                                     all_ports=all_ports)
            runner(cmd, timeout=timeout)

            # Conexión propia de este hilo: SQLite no permite compartirla entre hilos
            db = Database(db_path)
            try:
                result = process_scan_xml(db, project_id, xml_path, level,
                                          data_dir=data_dir)
            finally:
                db.close()
        except (NmapError, ValueError) as error:
            self._update(project_id, status="error", finished_at=datetime.now(),
                         message=str(error))
        except Exception as error:  # noqa: BLE001 - cualquier fallo debe llegar a la interfaz
            self._update(project_id, status="error", finished_at=datetime.now(),
                         message=f"Error inesperado al procesar el escaneo: {error}")
        else:
            self._update(project_id, status="done", finished_at=datetime.now(),
                         scan_id=result["scan_id"], cve_count=result["cve_count"],
                         missing_sources=result["missing_sources"])
