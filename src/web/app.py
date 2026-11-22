"""Aplicación web de ORCA (FastAPI + plantillas Jinja + HTMX)."""

from datetime import datetime, timezone
from pathlib import Path

from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from src.analysis.ranking import rank_findings
from src.analysis.status import DISMISSED_STATUSES
from src.db.database import Database
from src.scanning.nmap_runner import LEVELS, run_nmap
from src.scanning.targets import validate_target
from src.web.jobs import DEFAULT_SCANS_DIR, ScanInProgressError, ScanJobs

WEB_DIR = Path(__file__).resolve().parent
TEMPLATES_DIR = WEB_DIR / "templates"
STATIC_DIR = WEB_DIR / "static"

# Base de datos por defecto, en la carpeta del usuario (fuera del repositorio)
DEFAULT_DB_PATH = Path.home() / ".orca" / "orca.db"


def _format_datetime(value):
    # "2026-11-22 10:00:00" (UTC, como lo guarda SQLite) -> "22/11/2026 11:00" en hora local
    if not value:
        return ""
    try:
        moment = datetime.strptime(value, "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return value
    return moment.replace(tzinfo=timezone.utc).astimezone().strftime("%d/%m/%Y %H:%M")


templates = Jinja2Templates(directory=str(TEMPLATES_DIR))
templates.env.filters["datetime"] = _format_datetime


async def get_db(request: Request):
    # Abre un Database por petición y lo cierra al terminar.
    # Es async para que la conexión se cree, se use y se cierre en el mismo hilo
    # (el del bucle de eventos): SQLite no permite usarla desde otro hilo.
    db = Database(request.app.state.db_path)
    try:
        yield db
    finally:
        db.close()


def _is_htmx(request):
    # True si la petición la ha hecho HTMX (y espera solo un fragmento de HTML)
    return request.headers.get("HX-Request") == "true"


def _project_cards(db):
    # Datos de cada tarjeta de proyecto, del más reciente al más antiguo
    cards = []
    for project in sorted(db.get_projects(), key=lambda p: p["id"], reverse=True):
        card = {
            "id": project["id"],
            "name": project["name"],
            "target": project["target"],
            "description": project["description"],
            "last_scan_at": None,
            "cve_count": None,
            "top": None,
        }
        scans = db.get_scans(project["id"])
        if scans:
            last_scan = scans[-1]
            ranking = rank_findings(db, last_scan["id"])
            card["last_scan_at"] = last_scan["created_at"]
            card["cve_count"] = len(ranking)
            card["top"] = ranking[0] if ranking else None
        cards.append(card)
    return cards


def _empty_form():
    # Valores y errores del formulario de nuevo proyecto, vacíos
    return {"values": {"name": "", "target": "", "description": ""}, "errors": {}}


# Opciones de puertos del Nivel 2: valor del formulario -> all_ports
PORT_OPTIONS = {"top1000": False, "all": True}

# Nombre de cada fuente de datos para los avisos de la interfaz
SOURCE_LABELS = {"exploit-db": "Exploit-DB", "kev": "KEV", "epss": "EPSS"}


def _get_project(db, project_id):
    # Devuelve el proyecto o lanza 404 si no existe
    for project in db.get_projects():
        if project["id"] == project_id:
            return project
    raise HTTPException(status_code=404, detail="Proyecto no encontrado")


def _cve_count(db, scan_id):
    # CVE del escaneo sin contar falsos positivos ni descartados (como el ranking)
    return sum(
        1 for finding in db.get_cve_findings(scan_id)
        if finding["status"] not in DISMISSED_STATUSES
    )


def _scan_rows(db, project_id):
    # Escaneos del proyecto, del más reciente al más antiguo
    rows = []
    for scan in reversed(db.get_scans(project_id)):
        rows.append({
            "id": scan["id"],
            "created_at": scan["created_at"],
            "type": scan["type"],
            "label": LEVELS.get(scan["type"], scan["type"]),
            "cve_count": _cve_count(db, scan["id"]),
        })
    return rows


def _sentinel_ports(db, project_id):
    # Puertos TCP abiertos del último escaneo del proyecto (los que escanea el Nivel 1)
    scans = db.get_scans(project_id)
    if not scans:
        return {"has_scans": False, "ports": []}
    ports = set()
    for host in db.get_hosts(scans[-1]["id"]):
        for port in db.get_ports(host["id"]):
            if port["state"] == "open" and port["protocol"] in (None, "tcp"):
                ports.add(port["number"])
    return {"has_scans": True, "ports": sorted(ports)}


def _default_scan_form():
    # Valores y errores del formulario de nuevo escaneo, por defecto
    return {"values": {"level": "completo", "ports": "top1000", "authorized": False},
            "errors": {}}


def create_app(db_path=DEFAULT_DB_PATH, data_dir=None, scans_dir=None, nmap_runner=None):
    # Crea la aplicación sobre la base de datos indicada (y la inicializa).
    # data_dir, scans_dir y nmap_runner son para los tests: en uso normal, None
    # (rutas por defecto y Nmap real).
    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    db = Database(db_path)
    try:
        db.init_db()
    finally:
        db.close()

    app = FastAPI(title="ORCA", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.db_path = str(db_path)
    app.state.data_dir = data_dir
    app.state.scans_dir = scans_dir or DEFAULT_SCANS_DIR
    app.state.nmap_runner = nmap_runner or run_nmap
    app.state.scan_jobs = ScanJobs()
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    def render_projects(request, db, form=None, status_code=200):
        # Página completa de Proyectos, o solo la sección si la pide HTMX
        context = {
            "projects": _project_cards(db),
            "form": form,
            "active": "projects",
        }
        template = "partials/projects_section.html" if _is_htmx(request) else "projects.html"
        return templates.TemplateResponse(request, template, context, status_code=status_code)

    @app.get("/")
    async def projects_page(request: Request, db: Database = Depends(get_db)):
        return render_projects(request, db)

    @app.get("/projects/new")
    async def new_project_form(request: Request):
        # Fragmento con el formulario de nuevo proyecto (lo carga HTMX)
        return templates.TemplateResponse(
            request, "partials/project_form.html", {"form": _empty_form()}
        )

    @app.post("/projects")
    async def create_project(
        request: Request,
        name: str = Form(""),
        target: str = Form(""),
        description: str = Form(""),
        db: Database = Depends(get_db),
    ):
        form = {
            "values": {"name": name, "target": target, "description": description},
            "errors": {},
        }

        clean_name = name.strip()
        if not clean_name:
            form["errors"]["name"] = "El nombre es obligatorio."
        try:
            clean_target = validate_target(target)
        except ValueError as error:
            form["errors"]["target"] = str(error)

        if form["errors"]:
            # Se vuelve a mostrar el formulario con lo escrito y los errores
            return render_projects(request, db, form=form, status_code=422)

        db.add_project(clean_name, clean_target, description.strip() or None)

        if _is_htmx(request):
            return render_projects(request, db)
        # Sin HTMX: redirección para que recargar la página no repita el envío
        return RedirectResponse("/", status_code=303)

    # --- Pantalla de Proyecto ---

    def project_context(db, project, form=None, oob=False):
        # Datos comunes de la pantalla de Proyecto y de sus fragmentos
        job = app.state.scan_jobs.get(project["id"])
        return {
            "project": project,
            "scans": _scan_rows(db, project["id"]),
            "sentinel": _sentinel_ports(db, project["id"]),
            "form": form or _default_scan_form(),
            "job": job,
            "running": job is not None and job["status"] == "running",
            "levels": LEVELS,
            "source_labels": SOURCE_LABELS,
            "oob": oob,
            "active": "projects",
        }

    def render_project(request, db, project, form=None, status_code=200):
        # Página completa del proyecto, o solo el panel de escaneo si la pide HTMX
        context = project_context(db, project, form=form)
        template = "partials/scan_panel.html" if _is_htmx(request) else "project.html"
        return templates.TemplateResponse(request, template, context, status_code=status_code)

    @app.get("/projects/{project_id}")
    async def project_page(project_id: int, request: Request, db: Database = Depends(get_db)):
        project = _get_project(db, project_id)
        context = project_context(db, project)
        return templates.TemplateResponse(request, "project.html", context)

    @app.post("/projects/{project_id}/scans")
    async def launch_scan(
        project_id: int,
        request: Request,
        level: str = Form(""),
        ports: str = Form("top1000"),
        authorized: str = Form(""),
        db: Database = Depends(get_db),
    ):
        # Solo se aceptan valores de las listas: nunca argumentos de Nmap libres
        project = _get_project(db, project_id)
        form = {
            "values": {"level": level, "ports": ports, "authorized": authorized == "yes"},
            "errors": {},
        }

        if authorized != "yes":
            form["errors"]["authorized"] = (
                "Debes confirmar que tienes autorización para escanear este objetivo."
            )

        sentinel_ports = None
        all_ports = False
        if level == "completo":
            if ports not in PORT_OPTIONS:
                form["errors"]["ports"] = "Opción de puertos no válida."
            else:
                all_ports = PORT_OPTIONS[ports]
        elif level == "ligero":
            sentinel_ports = _sentinel_ports(db, project_id)["ports"]
            if not sentinel_ports:
                form["errors"]["level"] = (
                    "El Nivel 1 necesita un escaneo anterior con puertos abiertos."
                )
        else:
            form["errors"]["level"] = "Nivel de escaneo no válido."

        if form["errors"]:
            return render_project(request, db, project, form=form, status_code=422)

        try:
            app.state.scan_jobs.start_scan(
                project_id,
                project["target"],
                level,
                app.state.db_path,
                ports=sentinel_ports,
                all_ports=all_ports,
                data_dir=app.state.data_dir,
                scans_dir=app.state.scans_dir,
                runner=app.state.nmap_runner,
            )
        except ScanInProgressError as error:
            form["errors"]["general"] = str(error)
            return render_project(request, db, project, form=form, status_code=409)

        if _is_htmx(request):
            return render_project(request, db, project)
        # Sin HTMX: redirección para que recargar la página no repita el envío
        return RedirectResponse(f"/projects/{project_id}", status_code=303)

    @app.get("/projects/{project_id}/scan-status")
    async def scan_status(project_id: int, request: Request, db: Database = Depends(get_db)):
        # Fragmento con el estado del escaneo. Cuando ya no está en curso, además
        # actualiza (fuera de banda) el formulario y la lista de escaneos.
        project = _get_project(db, project_id)
        context = project_context(db, project, oob=True)
        return templates.TemplateResponse(request, "partials/scan_status.html", context)

    return app
