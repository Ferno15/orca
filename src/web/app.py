"""Aplicación web de ORCA (FastAPI + plantillas Jinja + HTMX)."""

from datetime import datetime, timezone
from pathlib import Path

from fastapi import Depends, FastAPI, Form, Request
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from src.analysis.ranking import rank_findings
from src.db.database import Database
from src.web.targets import validate_target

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


def create_app(db_path=DEFAULT_DB_PATH):
    # Crea la aplicación sobre la base de datos indicada (y la inicializa)
    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    db = Database(db_path)
    try:
        db.init_db()
    finally:
        db.close()

    app = FastAPI(title="ORCA", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.db_path = str(db_path)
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

    return app
