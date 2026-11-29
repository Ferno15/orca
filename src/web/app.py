"""Aplicación web de ORCA (FastAPI + plantillas Jinja + HTMX)."""

import os
from datetime import datetime, timezone
from typing import Optional
from pathlib import Path

import urllib.error

from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.exception_handlers import http_exception_handler
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.background import BackgroundTask
from starlette.exceptions import HTTPException as StarletteHTTPException

from src.ai import ollama
from src.ai.suggestions import (
    generate_cve_suggestion,
    generate_scan_suggestion,
    latest_cve_suggestion,
    latest_scan_suggestion,
    scan_vectors,
    stored_scan_analysis,
)
from src.analysis.ranking import (
    CVSS_MAX,
    EPSS_MAX,
    EXPLOIT_MAX,
    KEV_POINTS,
    RANSOMWARE_BONUS,
    _exploit_component,
    _truncate_percent,
    rank_findings,
    score_finding,
)
from src.analysis.attack import attack_phases, phases_for_types
from src.analysis.diff import compare_scans
from src.analysis.status import DISMISSED_STATUSES, STATUSES
from src.analysis.summary import summarize_services
from src.db.database import Database
from src.enrichment import sources
from src.pipeline import refresh_scan_intelligence
from src.scanning.nmap_runner import LEVELS, run_nmap
from src.scanning.targets import validate_target
from src.web.jobs import DEFAULT_SCANS_DIR, ScanInProgressError, ScanJobs
from src.web.security import (
    DEFAULT_ALLOWED_HOSTS,
    CSRFMiddleware,
    SecurityHeadersMiddleware,
    SpanishTrustedHostMiddleware,
    new_csrf_token,
)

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


def _format_percent(value):
    # EPSS en % truncado a 1 decimal, como en el ranking (0.99999 -> "99.9 %"); None -> "—"
    if value is None:
        return "—"
    return f"{_truncate_percent(value)} %"


def _format_cvss(value):
    # CVSS con un decimal; None -> "—"
    return "—" if value is None else f"{value:.1f}"


def _score_tier(score):
    # Tramo de color de una puntuación: >= 70 rojo, 50-69 naranja, 30-49 amarillo, < 30 gris
    if score >= 70:
        return "tier-critical"
    if score >= 50:
        return "tier-high"
    if score >= 30:
        return "tier-medium"
    return "tier-low"


templates = Jinja2Templates(directory=str(TEMPLATES_DIR))
# Autoescapado en TODAS las plantillas (Starlette ya lo activa; se fija aquí de forma
# explícita): notas, textos de KEV y títulos de Exploit-DB nunca se pintan como HTML.
templates.env.autoescape = True
templates.env.filters["datetime"] = _format_datetime
templates.env.filters["percent"] = _format_percent
templates.env.filters["cvss"] = _format_cvss
templates.env.filters["score_tier"] = _score_tier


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
        # Cambios respecto al escaneo anterior ("—" en el primero)
        diff = compare_scans(db, scan["id"])
        rows.append({
            "id": scan["id"],
            "created_at": scan["created_at"],
            "type": scan["type"],
            "label": LEVELS.get(scan["type"], scan["type"]),
            "cve_count": _cve_count(db, scan["id"]),
            "changes": diff["summary"]["text"] if diff else "—",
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


# --- Pestañas Resumen, Ranking y Reglas ---

TABS = {"summary": "Resumen", "ranking": "Ranking", "rules": "Reglas", "changes": "Cambios"}

# Textos de la interfaz
SEVERITY_LABELS = {
    "critical": "Crítica", "high": "Alta", "medium": "Media", "low": "Baja", "info": "Info",
}
EXPLOIT_TYPE_LABELS = {"remote": "Remoto", "webapps": "Web", "local": "Local", "dos": "DoS"}
STATUS_LABELS = {
    "pendiente": "Pendiente",
    "verificado": "Verificado",
    "falso_positivo": "Falso positivo",
    "descartado": "Descartado",
}
# Estados que se pueden elegir en el filtro del ranking
STATUS_FILTERS = ("pendiente", "verificado")


def _get_scan(db, project_id, scan_id):
    # Devuelve el escaneo solo si pertenece al proyecto; si no, 404
    for scan in db.get_scans(project_id):
        if scan["id"] == scan_id:
            return scan
    raise HTTPException(status_code=404, detail="Escaneo no encontrado")


def _service_label(port, protocol, product, version, name=None):
    # "22/tcp · OpenSSH 6.6.1p1"; sin producto, el nombre del servicio
    software = " ".join(part for part in (product, version) if part) or name or ""
    where = f"{port}/{protocol or '?'}" if port is not None else "Sin puerto"
    return f"{where} · {software}" if software else where


def _ranking_data(db, scan_id, service="", status="", include_dismissed=False):
    # Filas del ranking con su puesto, filtradas por servicio y estado
    ranking = rank_findings(db, scan_id, include_dismissed=include_dismissed)
    ransomware = {
        finding["id"]: finding["kev_ransomware"]
        for finding in db.get_cve_findings_detail(scan_id)
    }

    # Opciones del filtro de servicio: los servicios con CVE del escaneo
    service_options = {}
    for item in rank_findings(db, scan_id, include_dismissed=True):
        if item["service_id"] is not None and item["service_id"] not in service_options:
            service_options[item["service_id"]] = _service_label(
                item["port"], item["protocol"], item["product"], item["version"],
                item["service"],
            )

    # Solo se aceptan valores de las listas; cualquier otro equivale a "todos"
    service_id = int(service) if service.isdigit() and int(service) in service_options else None
    status = status if status in STATUS_FILTERS else ""

    rows = []
    for position, item in enumerate(ranking, start=1):
        if service_id is not None and item["service_id"] != service_id:
            continue
        if status and item["status"] != status:
            continue
        rows.append(dict(item, position=position,
                         kev_ransomware=ransomware.get(item["finding_id"]),
                         dismissed=item["status"] in DISMISSED_STATUSES,
                         # Fase del ataque (MITRE ATT&CK), solo para mostrar
                         attack_phases=attack_phases(db.get_exploits(item["finding_id"]))))

    return {
        "rows": rows,
        "total": len(ranking),
        "service_options": sorted(service_options.items(), key=lambda option: option[1]),
        "filters": {"service": service_id, "status": status,
                    "include_dismissed": include_dismissed},
    }


def _summary_data(db, scan_id):
    # Tarjetas de la pestaña Resumen (una por servicio con CVE)
    services = summarize_services(db, scan_id)
    for service in services:
        service["label"] = _service_label(service["port"], service["protocol"],
                                          service["product"], service["version"],
                                          service["service"])
    return {"services": services}


def _rules_data(db, scan_id):
    # Findings sin CVE del escaneo (reglas propias)
    return {"rule_findings": db.get_rule_findings_detail(scan_id)}


def _port_label(ip, port, protocol, product=None):
    # "10.0.0.5:22/tcp · OpenSSH"; sin puerto, solo la IP
    where = f"{ip}:{port}/{protocol or '?'}" if port is not None else ip
    return f"{where} · {product}" if product else where


def _changes_data(db, project_id, scan_id, compare_id=None):
    # Pestaña Cambios: comparación con el escaneo anterior (o con compare_id)
    scans = db.get_scans(project_id)
    position = [scan["id"] for scan in scans].index(scan_id)
    # Escaneos más antiguos que el seleccionado, del más reciente al más antiguo
    older = [
        {"id": scan["id"], "created_at": scan["created_at"],
         "label": LEVELS.get(scan["type"], scan["type"])}
        for scan in reversed(scans[:position])
    ]

    # Solo se compara con escaneos más antiguos; cualquier otro, el anterior por defecto
    if compare_id not in {scan["id"] for scan in older}:
        compare_id = None
    diff = compare_scans(db, scan_id, compare_id)

    # CVE nuevas agrupadas por puerto (las listas ya vienen ordenadas)
    groups = []
    if diff:
        for cve in diff["cves_new"]:
            label = _port_label(cve["ip"], cve["port"], cve["protocol"], cve["product"])
            if not groups or groups[-1]["label"] != label:
                groups.append({"label": label, "cves": []})
            groups[-1]["cves"].append(cve)

    return {
        "diff": diff,
        "compare_options": older,
        "compare_id": diff["old_scan"]["id"] if diff else None,
        "cves_new_groups": groups,
    }


def _results_context(db, project, scan_id=None, tab="summary", ranking_filters=None,
                     compare_id=None, ai_client=None):
    # Datos del bloque de resultados: selector de escaneo, pestañas y contenido
    scans = [
        {"id": scan["id"], "created_at": scan["created_at"],
         "label": LEVELS.get(scan["type"], scan["type"])}
        for scan in reversed(db.get_scans(project["id"]))
    ]
    context = {
        "project": project,
        "result_scans": scans,
        "selected_scan_id": None,
        "tab": tab,
        "tabs": TABS,
        "severity_labels": SEVERITY_LABELS,
        "exploit_type_labels": EXPLOIT_TYPE_LABELS,
        "status_labels": STATUS_LABELS,
    }
    if not scans:
        return context

    selected = scan_id if scan_id is not None else scans[0]["id"]
    context["selected_scan_id"] = selected
    # Prefijo de las rutas de las pestañas de este escaneo
    context["base_url"] = f"/projects/{project['id']}/scans/{selected}"
    if tab == "ranking":
        context.update(_ranking_data(db, selected, **(ranking_filters or {})))
    elif tab == "rules":
        context.update(_rules_data(db, selected))
    elif tab == "changes":
        context.update(_changes_data(db, project["id"], selected, compare_id))
    else:
        context.update(_summary_data(db, selected))
        if ai_client is not None:
            context.update(_ai_scan_context(db, project["id"], selected, ai_client))
    return context


# --- Panel de detalle de una CVE ---

# Longitud máxima de las notas del auditor
NOTES_MAX_LENGTH = 5000

# Segundos que HTMX espera de más sobre ORCA_OLLAMA_TIMEOUT: así siempre llega antes
# la respuesta del servidor (con el error de tiempo agotado) que el corte del navegador
AI_HTMX_MARGIN = 15

KEV_RANSOMWARE_LABELS = {
    "Known": "Sí, usada en campañas de ransomware",
    "Unknown": "No consta",
}


def _get_cve_finding(db, project_id, finding_id):
    # Finding con CVE (con host, puerto y servicio) solo si es de un escaneo del proyecto
    for scan in db.get_scans(project_id):
        for finding in db.get_cve_findings_detail(scan["id"]):
            if finding["id"] == finding_id:
                return finding
    raise HTTPException(status_code=404, detail="Hallazgo no encontrado")


def _ai_context(db, finding_id, ai_client, error=None):
    # Datos de la sección "Sugerencia de la IA": la más reciente (o None), el modelo y
    # el tiempo máximo de la petición de HTMX (el del servidor más un margen)
    return {
        "ai_suggestion": latest_cve_suggestion(db, finding_id),
        "ai_model": ai_client.model,
        "ai_error": error,
        "ai_htmx_timeout_ms": int((ai_client.timeout + AI_HTMX_MARGIN) * 1000),
    }


def _ai_scan_context(db, project_id, scan_id, ai_client, error=None):
    # Datos de la sección "Análisis del objetivo (IA)" de la pestaña Resumen
    # (partials/ai_scan_analysis.html): los vectores (datos de ORCA, sin IA, recalculados
    # cada vez) y el último razonamiento guardado de la IA
    suggestion = latest_scan_suggestion(db, scan_id)
    # La fase del ataque se añade aquí, solo para la interfaz: el mensaje para la IA se
    # construye aparte (build_scan_message) y no la incluye
    vectors = [
        dict(vector, attack_phases=phases_for_types(
            exploit_type for exploit_type, _ in vector["exploits_by_type"]))
        for vector in scan_vectors(db, scan_id)
    ]
    return {
        "scan_ai_section": True,
        "scan_vectors": vectors,
        "scan_ai_suggestion": suggestion,
        "scan_ai_analysis": stored_scan_analysis(suggestion),
        "scan_ai_model": ai_client.model,
        "scan_ai_error": error,
        # El análisis usa su propio tiempo máximo (ollama.SCAN_TIMEOUT)
        "scan_ai_htmx_timeout_ms": int((ollama.SCAN_TIMEOUT + AI_HTMX_MARGIN) * 1000),
        "scan_ai_url": f"/projects/{project_id}/scans/{scan_id}/ai-analysis",
        "exploit_type_labels": EXPLOIT_TYPE_LABELS,
    }


def _detail_context(db, project, finding, form=None, saved=False, ai_client=None):
    # Datos del panel de detalle: puntuación con desglose, KEV, EPSS, exploits y revisión
    exploits = db.get_exploits(finding["id"])
    result = score_finding(finding, exploits)
    _, best_exploit_type, _ = _exploit_component(exploits)

    maxima = [
        ("exploit", "Exploit", EXPLOIT_MAX),
        ("kev", "KEV", KEV_POINTS + RANSOMWARE_BONUS),
        ("epss", "EPSS", EPSS_MAX),
        ("cvss", "CVSS", CVSS_MAX),
    ]
    breakdown = [
        {
            "label": label,
            "value": result["breakdown"][key],
            "max": maximum,
            "percent": min(100, round(result["breakdown"][key] / maximum * 100)),
        }
        for key, label, maximum in maxima
    ]

    context = _ai_context(db, finding["id"], ai_client) if ai_client is not None else {}
    return context | {
        "project": project,
        "finding": finding,
        "exploits": exploits,
        "best_exploit_type": best_exploit_type,
        "attack_phases": attack_phases(exploits),
        "score": result["score"],
        "summary": result["summary"],
        "breakdown": breakdown,
        "form": form or {
            "values": {"status": finding["status"], "notes": finding["notes"] or ""},
            "errors": {},
        },
        "saved": saved,
        "statuses": STATUSES,
        "status_labels": STATUS_LABELS,
        "severity_labels": SEVERITY_LABELS,
        "exploit_type_labels": EXPLOIT_TYPE_LABELS,
        "kev_ransomware_labels": KEV_RANSOMWARE_LABELS,
        "notes_max_length": NOTES_MAX_LENGTH,
    }


# --- Fuentes de datos ---

def _stale_sources(data_dir):
    # Fuentes que faltan o están desactualizadas, con su texto para el aviso
    stale = []
    for status in sources.get_sources_status(data_dir, with_details=False):
        if not status["stale"]:
            continue
        if not status["exists"]:
            when = "no descargada"
        else:
            days = status["age_days"]
            when = f"hace {days} día" if days == 1 else f"hace {days} días"
        stale.append({"key": status["key"], "name": status["name"], "when": when})
    return stale


def _update_error_message(name, error):
    # Mensaje legible cuando falla la descarga de una fuente
    if isinstance(error, urllib.error.URLError):
        reason = getattr(error, "reason", error)
        return (f"No se ha podido actualizar {name}: no hay conexión o el servidor no "
                f"responde ({reason}). Se conserva la copia anterior.")
    return (f"No se ha podido actualizar {name}: {error}. "
            "Se conserva la copia anterior.")


def _update_one_source(key, data_dir):
    # Actualiza una fuente (en un hilo del threadpool); devuelve el mensaje para su tarjeta
    name = sources.SOURCES[key]["name"]
    try:
        sources.update_source(key, data_dir)
    except Exception as error:  # noqa: BLE001 - cualquier fallo se muestra en la tarjeta
        return {"ok": False, "text": _update_error_message(name, error)}
    return {"ok": True, "text": f"{name} actualizada."}


# --- IA local (Ollama) ---

def _env_timeout(name, default):
    # Segundos de una variable de entorno; si falta o no es un número positivo, default
    try:
        value = float(os.environ.get(name, ""))
    except ValueError:
        return default
    return value if value > 0 else default


def _ai_client_from_env():
    # Cliente de Ollama configurado SOLO con variables de entorno (nunca desde la web)
    return ollama.OllamaClient(
        url=os.environ.get("ORCA_OLLAMA_URL") or ollama.DEFAULT_URL,
        model=os.environ.get("ORCA_OLLAMA_MODEL") or ollama.DEFAULT_MODEL,
        timeout=_env_timeout("ORCA_OLLAMA_TIMEOUT", ollama.DEFAULT_TIMEOUT),
    )


def _ai_status(ai_client):
    # Estado de Ollama para "Fuentes de datos"; status() no lanza, pero por si acaso
    # un fallo inesperado nunca debe tumbar la página
    try:
        return ai_client.status()
    except Exception as error:  # noqa: BLE001 - se muestra como "no disponible"
        return {"available": False, "reason": f"Error al comprobar Ollama: {error}",
                "model": ai_client.model, "url": ai_client.url}


def create_app(db_path=DEFAULT_DB_PATH, data_dir=None, scans_dir=None, nmap_runner=None,
               ai_client=None, allowed_hosts=DEFAULT_ALLOWED_HOSTS):
    # Crea la aplicación sobre la base de datos indicada (y la inicializa).
    # data_dir, scans_dir, nmap_runner y ai_client son para los tests: en uso normal,
    # None (rutas por defecto, Nmap real y Ollama según las variables de entorno).
    # allowed_hosts: nombres aceptados en la cabecera Host (contra DNS rebinding); el
    # valor por defecto, solo 127.0.0.1 y localhost, es el de producción.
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
    app.state.ai_client = ai_client or _ai_client_from_env()
    # Servidor de uvicorn (lo guarda __main__.py); None en los tests
    app.state.server = None
    # Token CSRF de esta instancia: base.html lo entrega a HTMX (hx-headers) y
    # CSRFMiddleware lo exige en cada POST/PUT/PATCH/DELETE
    app.state.csrf_token = new_csrf_token()

    # Bastionado (src/web/security.py). El último que se añade es el más externo:
    # cabeceras de seguridad -> Host permitido -> origen y token CSRF -> rutas
    app.add_middleware(CSRFMiddleware, token=app.state.csrf_token)
    app.add_middleware(SpanishTrustedHostMiddleware, allowed_hosts=allowed_hosts)
    app.add_middleware(SecurityHeadersMiddleware)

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

    def project_context(db, project, form=None, oob=False, include_results=False):
        # Datos comunes de la pantalla de Proyecto y de sus fragmentos
        job = app.state.scan_jobs.get(project["id"])
        if job is not None and job["status"] == "done":
            # Mismo criterio que la lista de escaneos: sin falsos positivos ni descartados
            job["cve_count"] = _cve_count(db, job["scan_id"])
        context = (_results_context(db, project, ai_client=app.state.ai_client)
                   if include_results else {})
        return context | {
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
        context = project_context(db, project, include_results=True)
        context["stale_sources"] = _stale_sources(app.state.data_dir)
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
        context = project_context(db, project, oob=True, include_results=True)
        return templates.TemplateResponse(request, "partials/scan_status.html", context)

    # --- Pestañas de resultados (fragmentos HTMX) ---

    def render_results(request, db, project_id, scan_id, tab, ranking_filters=None):
        # Bloque de resultados del escaneo; el escaneo debe ser de ese proyecto
        project = _get_project(db, project_id)
        _get_scan(db, project_id, scan_id)
        context = _results_context(db, project, scan_id, tab, ranking_filters,
                                   ai_client=app.state.ai_client)
        context["oob"] = False
        return templates.TemplateResponse(request, "partials/scan_results.html", context)

    @app.get("/projects/{project_id}/scans/{scan_id}/summary")
    async def summary_tab(project_id: int, scan_id: int, request: Request,
                          db: Database = Depends(get_db)):
        return render_results(request, db, project_id, scan_id, "summary")

    @app.get("/projects/{project_id}/scans/{scan_id}/ranking")
    async def ranking_tab(project_id: int, scan_id: int, request: Request,
                          service: str = "", status: str = "", include_dismissed: str = "",
                          db: Database = Depends(get_db)):
        filters = {"service": service, "status": status,
                   "include_dismissed": include_dismissed == "1"}
        if request.headers.get("HX-Target") == "ranking-results":
            # Cambio de filtros: solo se sustituye la tabla, no el bloque entero
            project = _get_project(db, project_id)
            _get_scan(db, project_id, scan_id)
            context = _results_context(db, project, scan_id, "ranking", filters)
            return templates.TemplateResponse(request, "partials/ranking_results.html", context)
        return render_results(request, db, project_id, scan_id, "ranking", filters)

    @app.get("/projects/{project_id}/scans/{scan_id}/rules")
    async def rules_tab(project_id: int, scan_id: int, request: Request,
                        db: Database = Depends(get_db)):
        return render_results(request, db, project_id, scan_id, "rules")

    @app.get("/projects/{project_id}/scans/{scan_id}/changes")
    async def changes_tab(project_id: int, scan_id: int, request: Request,
                          compare: Optional[int] = None, db: Database = Depends(get_db)):
        # Los dos escaneos deben ser del proyecto de la URL (si no, 404)
        project = _get_project(db, project_id)
        _get_scan(db, project_id, scan_id)
        if compare is not None:
            _get_scan(db, project_id, compare)
            if compare == scan_id:
                compare = None
        context = _results_context(db, project, scan_id, "changes", compare_id=compare)
        context["oob"] = False
        return templates.TemplateResponse(request, "partials/scan_results.html", context)

    # --- Panel de detalle de una CVE (fragmentos HTMX) ---

    @app.get("/projects/{project_id}/findings/{finding_id}")
    async def finding_detail(project_id: int, finding_id: int, request: Request,
                             db: Database = Depends(get_db)):
        project = _get_project(db, project_id)
        finding = _get_cve_finding(db, project_id, finding_id)
        return templates.TemplateResponse(
            request, "partials/detail_panel.html",
            _detail_context(db, project, finding, ai_client=app.state.ai_client),
        )

    @app.post("/projects/{project_id}/findings/{finding_id}/ai-suggestion")
    async def suggest_verification(project_id: int, finding_id: int, request: Request,
                                   db: Database = Depends(get_db)):
        # Genera (o regenera) la sugerencia de la IA y devuelve solo su sección.
        # Si Ollama falla, la sección muestra el motivo: nunca un 500 por su culpa.
        project = _get_project(db, project_id)
        finding = _get_cve_finding(db, project_id, finding_id)
        db_path, ai_client = app.state.db_path, app.state.ai_client

        def run():
            # En un hilo del threadpool (la IA tarda), con su propia conexión a SQLite
            thread_db = Database(db_path)
            try:
                generate_cve_suggestion(thread_db, finding, ai_client)
            finally:
                thread_db.close()

        error = None
        try:
            await run_in_threadpool(run)
        except ollama.OllamaError as exc:
            error = str(exc)

        context = {"project": project, "finding": finding}
        context.update(_ai_context(db, finding_id, ai_client, error=error))
        return templates.TemplateResponse(request, "partials/ai_suggestion.html", context)

    @app.post("/projects/{project_id}/scans/{scan_id}/ai-analysis")
    async def analyze_scan(project_id: int, scan_id: int, request: Request,
                           db: Database = Depends(get_db)):
        # Genera (o regenera) el análisis del objetivo de la IA y devuelve solo su
        # sección. Si Ollama falla o la respuesta no es el JSON esperado, la sección
        # muestra el motivo (y los vectores siguen visibles): nunca un 500.
        project = _get_project(db, project_id)
        _get_scan(db, project_id, scan_id)
        db_path, ai_client = app.state.db_path, app.state.ai_client

        def run():
            # En un hilo del threadpool (la IA tarda), con su propia conexión a SQLite
            thread_db = Database(db_path)
            try:
                generate_scan_suggestion(thread_db, scan_id, ai_client)
            finally:
                thread_db.close()

        error = None
        try:
            await run_in_threadpool(run)
        except ollama.OllamaError as exc:
            error = str(exc)

        context = {"project": project}
        context.update(_ai_scan_context(db, project_id, scan_id, ai_client, error=error))
        return templates.TemplateResponse(request, "partials/ai_scan_analysis.html", context)

    @app.post("/projects/{project_id}/findings/{finding_id}/review")
    async def review_finding(
        project_id: int,
        finding_id: int,
        request: Request,
        status: str = Form(""),
        notes: str = Form(""),
        db: Database = Depends(get_db),
    ):
        project = _get_project(db, project_id)
        finding = _get_cve_finding(db, project_id, finding_id)

        form = {"values": {"status": status, "notes": notes}, "errors": {}}
        if status not in STATUSES:
            form["errors"]["status"] = "Estado no válido."
        if len(notes) > NOTES_MAX_LENGTH:
            form["errors"]["notes"] = (
                f"Las notas no pueden superar los {NOTES_MAX_LENGTH:,} caracteres "
                f"(ahora tienen {len(notes):,})."
            ).replace(",", ".")
        if form["errors"]:
            # Se vuelve a mostrar el panel con lo escrito y los errores
            return templates.TemplateResponse(
                request, "partials/detail_panel.html",
                _detail_context(db, project, finding, form=form,
                                ai_client=app.state.ai_client),
                status_code=422,
            )

        db.update_finding_review(finding_id, status, notes)
        finding = _get_cve_finding(db, project_id, finding_id)
        # El evento hace que la tabla del ranking se recargue con los filtros actuales
        return templates.TemplateResponse(
            request, "partials/detail_panel.html",
            _detail_context(db, project, finding, saved=True,
                            ai_client=app.state.ai_client),
            headers={"HX-Trigger": "ranking-refresh"},
        )

    # --- Actualizar inteligencia de un escaneo (sin volver a escanear) ---

    @app.post("/projects/{project_id}/scans/{scan_id}/refresh")
    async def refresh_intelligence(
        project_id: int,
        scan_id: int,
        request: Request,
        tab: str = Form("summary"),
        service: str = Form(""),
        status: str = Form(""),
        include_dismissed: str = Form(""),
        db: Database = Depends(get_db),
    ):
        project = _get_project(db, project_id)
        _get_scan(db, project_id, scan_id)
        db_path, data_dir = app.state.db_path, app.state.data_dir

        def run():
            # En un hilo del threadpool, con su propia conexión (SQLite no la comparte)
            thread_db = Database(db_path)
            try:
                return refresh_scan_intelligence(thread_db, scan_id, data_dir=data_dir)
            finally:
                thread_db.close()

        result = await run_in_threadpool(run)

        # Se vuelve a cargar la pestaña activa (con los filtros del ranking, si los hay)
        tab = tab if tab in TABS else "summary"
        filters = None
        if tab == "ranking":
            filters = {"service": service, "status": status,
                       "include_dismissed": include_dismissed == "1"}
        context = _results_context(db, project, scan_id, tab, filters,
                                   ai_client=app.state.ai_client)
        context.update({"oob": False, "refresh_result": result,
                        "source_labels": SOURCE_LABELS})
        return templates.TemplateResponse(request, "partials/scan_results.html", context)

    # --- Fuentes de datos ---

    def sources_context(messages=None, ai_status=None):
        return {
            "sources": sources.get_sources_status(app.state.data_dir),
            "messages": messages or {},
            "ai_status": ai_status,
            "active": "sources",
        }

    async def check_ai():
        # Estado de Ollama en el threadpool (como mucho STATUS_TIMEOUT s, sin bloquear)
        return await run_in_threadpool(_ai_status, app.state.ai_client)

    @app.get("/sources")
    async def sources_page(request: Request):
        return templates.TemplateResponse(
            request, "sources.html", sources_context(ai_status=await check_ai())
        )

    @app.post("/sources/update-all")
    async def update_all_sources(request: Request):
        data_dir = app.state.data_dir

        def run():
            return {key: _update_one_source(key, data_dir) for key in sources.SOURCES}

        # La descarga va en el threadpool para no bloquear la aplicación
        messages = await run_in_threadpool(run)
        template = "partials/sources_grid.html" if _is_htmx(request) else "sources.html"
        return templates.TemplateResponse(
            request, template, sources_context(messages, ai_status=await check_ai())
        )

    @app.post("/sources/{key}/update")
    async def update_one_source(key: str, request: Request):
        # Solo claves de SOURCES: cualquier otra, 404
        if key not in sources.SOURCES:
            raise HTTPException(status_code=404, detail="Fuente de datos no encontrada")
        message = await run_in_threadpool(_update_one_source, key, app.state.data_dir)
        context = sources_context({key: message})
        if _is_htmx(request):
            context["source"] = next(s for s in context["sources"] if s["key"] == key)
            return templates.TemplateResponse(request, "partials/source_card.html", context)
        context["ai_status"] = await check_ai()
        return templates.TemplateResponse(request, "sources.html", context)

    # --- Cerrar ORCA y comprobación de instancia ---

    @app.post("/shutdown")
    async def shutdown(request: Request):
        # Devuelve la página de despedida y, después de enviarla, detiene uvicorn
        server = app.state.server

        def stop_server():
            server.should_exit = True

        template = "partials/shutdown_message.html" if _is_htmx(request) else "shutdown.html"
        return templates.TemplateResponse(
            request, template, {"active": None},
            background=BackgroundTask(stop_server) if server is not None else None,
        )

    @app.get("/health")
    async def health():
        # Lo usa __main__.py para saber si ya hay un ORCA escuchando en un puerto
        return JSONResponse({"app": "orca"})

    # --- Página 404 propia ---

    @app.exception_handler(StarletteHTTPException)
    async def not_found_page(request: Request, exc: StarletteHTTPException):
        # 404 en HTML con el diseño de ORCA; el resto de errores, como siempre
        if exc.status_code != 404:
            return await http_exception_handler(request, exc)
        message = exc.detail if exc.detail and exc.detail != "Not Found" else (
            "La página que buscas no existe."
        )
        return templates.TemplateResponse(
            request, "404.html", {"message": message, "active": None}, status_code=404
        )

    return app
