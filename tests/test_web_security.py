"""Bastionado de la interfaz web: Host permitido, CSRF (origen + token) y cabeceras."""

import pytest
from fastapi.testclient import TestClient

from src.db.database import Database
from src.web.app import create_app
from tests.web_client import BASE_URL, secure_client


@pytest.fixture
def app(tmp_path):
    # Aplicación con los valores por defecto de producción (Host y CSRF estrictos)
    return create_app(tmp_path / "orca.db", data_dir=tmp_path / "data",
                      scans_dir=tmp_path / "scans")


@pytest.fixture
def raw(app):
    # Cliente "desnudo": Host permitido, pero sin Origin ni token por defecto
    return TestClient(app, base_url=BASE_URL)


def _good_headers(app, **extra):
    headers = {"Origin": BASE_URL, "X-CSRF-Token": app.state.csrf_token}
    headers.update(extra)
    return headers


def _project_names(app):
    db = Database(app.state.db_path)
    try:
        return [project["name"] for project in db.get_projects()]
    finally:
        db.close()


def _create(client, headers=None):
    return client.post("/projects", data={"name": "P", "target": "10.0.0.1"},
                       headers=headers, follow_redirects=False)


# --- Host (DNS rebinding) ---

def test_disallowed_host_is_rejected(app):
    client = TestClient(app, base_url="http://evil.example:8765")
    response = client.get("/")
    assert response.status_code == 400
    assert "host no permitido" in response.text


def test_rebinding_host_cannot_post_even_with_token(app):
    client = TestClient(app, base_url="http://evil.example:8765")
    response = _create(client, {"Origin": "http://evil.example:8765",
                                "X-CSRF-Token": app.state.csrf_token})
    assert response.status_code == 400
    assert _project_names(app) == []


def test_localhost_host_is_allowed(app):
    assert TestClient(app, base_url="http://localhost:8765").get("/").status_code == 200


def test_default_allowed_hosts_are_strict(app):
    # El cliente por defecto de TestClient ("testserver") no está permitido
    assert TestClient(app).get("/").status_code == 400


def test_allowed_hosts_is_configurable(tmp_path):
    custom = create_app(tmp_path / "orca.db", allowed_hosts=["testserver"])
    assert TestClient(custom).get("/").status_code == 200


# --- CSRF capa 1: origen ---

def test_post_without_origin_or_referer_is_rejected(app, raw):
    response = _create(raw, {"X-CSRF-Token": app.state.csrf_token})
    assert response.status_code == 403
    assert "Petición rechazada" in response.text
    assert _project_names(app) == []


def test_post_with_foreign_origin_is_rejected(app, raw):
    response = _create(raw, _good_headers(app, Origin="https://evil.example"))
    assert response.status_code == 403
    assert _project_names(app) == []


def test_post_with_same_host_other_port_is_rejected(app, raw):
    response = _create(raw, _good_headers(app, Origin="http://127.0.0.1:9999"))
    assert response.status_code == 403


def test_post_with_null_origin_is_rejected(app, raw):
    response = _create(raw, _good_headers(app, Origin="null"))
    assert response.status_code == 403


def test_post_with_same_origin_referer_and_no_origin_is_accepted(app, raw):
    headers = {"Referer": BASE_URL + "/projects/1", "X-CSRF-Token": app.state.csrf_token}
    response = _create(raw, headers)
    assert response.status_code == 303
    assert _project_names(app) == ["P"]


def test_post_with_foreign_referer_and_no_origin_is_rejected(app, raw):
    headers = {"Referer": "https://evil.example/ataque", "X-CSRF-Token": app.state.csrf_token}
    assert _create(raw, headers).status_code == 403


def test_post_with_sec_fetch_site_cross_site_is_rejected(app, raw):
    response = _create(raw, _good_headers(app, **{"Sec-Fetch-Site": "cross-site"}))
    assert response.status_code == 403
    assert _project_names(app) == []


def test_post_with_sec_fetch_site_same_origin_is_accepted(app, raw):
    response = _create(raw, _good_headers(app, **{"Sec-Fetch-Site": "same-origin"}))
    assert response.status_code == 303


# --- CSRF capa 2: token ---

def test_post_without_token_is_rejected(app, raw):
    response = _create(raw, {"Origin": BASE_URL})
    assert response.status_code == 403
    assert "token de seguridad" in response.text
    assert _project_names(app) == []


def test_post_with_wrong_token_is_rejected(app, raw):
    response = _create(raw, _good_headers(app, **{"X-CSRF-Token": "no-es-el-token"}))
    assert response.status_code == 403
    assert _project_names(app) == []


def test_post_with_non_ascii_token_is_rejected_without_error(app, raw):
    # Bytes no ASCII en la cabecera: 403, nunca un 500
    response = _create(raw, _good_headers(app, **{"X-CSRF-Token": "tókén".encode()}))
    assert response.status_code == 403


def test_token_is_per_instance(tmp_path, app, raw):
    other = create_app(tmp_path / "otra.db")
    assert other.state.csrf_token != app.state.csrf_token
    response = _create(raw, _good_headers(app, **{"X-CSRF-Token": other.state.csrf_token}))
    assert response.status_code == 403


def test_post_with_everything_correct_is_accepted(app, raw):
    response = _create(raw, _good_headers(app))
    assert response.status_code == 303
    assert _project_names(app) == ["P"]


@pytest.mark.parametrize("method", ["put", "patch", "delete"])
def test_other_unsafe_methods_are_checked(raw, method):
    # Sin ruta para esos métodos, pero el middleware los rechaza antes (403, no 405)
    assert getattr(raw, method)("/projects").status_code == 403


# --- Rutas sensibles ---

def test_shutdown_rejects_requests_without_token_or_origin(app, raw):
    stopped = []

    class FakeServer:
        @property
        def should_exit(self):
            return False

        @should_exit.setter
        def should_exit(self, value):
            stopped.append(value)

    app.state.server = FakeServer()
    assert raw.post("/shutdown").status_code == 403
    assert raw.post("/shutdown", headers={"Origin": BASE_URL}).status_code == 403
    assert raw.post("/shutdown",
                    headers={"X-CSRF-Token": app.state.csrf_token}).status_code == 403
    assert stopped == []

    assert raw.post("/shutdown", headers=_good_headers(app)).status_code == 200
    assert stopped == [True]


def test_scan_launch_rejects_requests_without_token_or_origin(app, raw):
    calls = []
    app.state.nmap_runner = lambda *args, **kwargs: calls.append(args)
    _create(raw, _good_headers(app))
    data = {"level": "completo", "ports": "top1000", "authorized": "yes"}

    assert raw.post("/projects/1/scans", data=data).status_code == 403
    assert raw.post("/projects/1/scans", data=data,
                    headers={"Origin": BASE_URL}).status_code == 403
    assert raw.post("/projects/1/scans", data=data,
                    headers={"X-CSRF-Token": app.state.csrf_token}).status_code == 403
    assert app.state.scan_jobs.get(1) is None
    assert calls == []


@pytest.mark.parametrize("path", [
    "/projects",
    "/projects/1/scans",
    "/projects/1/findings/1/review",
    "/projects/1/findings/1/ai-suggestion",
    "/projects/1/scans/1/ai-analysis",
    "/projects/1/scans/1/refresh",
    "/sources/update-all",
    "/sources/kev/update",
    "/shutdown",
])
def test_every_post_route_requires_token(raw, path):
    assert raw.post(path, headers={"Origin": BASE_URL}).status_code == 403


def test_all_post_routes_are_covered_by_the_list(app):
    # Si se añade una ruta POST nueva, hay que añadirla también al test anterior
    posts = sorted(route.path for route in app.routes
                   if "POST" in getattr(route, "methods", set()))
    assert posts == sorted([
        "/projects",
        "/projects/{project_id}/scans",
        "/projects/{project_id}/findings/{finding_id}/review",
        "/projects/{project_id}/findings/{finding_id}/ai-suggestion",
        "/projects/{project_id}/scans/{scan_id}/ai-analysis",
        "/projects/{project_id}/scans/{scan_id}/refresh",
        "/sources/update-all",
        "/sources/{key}/update",
        "/shutdown",
    ])


# --- GET sin token ---

def test_get_works_without_token_or_origin(raw):
    assert raw.get("/").status_code == 200
    assert raw.get("/projects/new").status_code == 200


def test_health_works_without_token(raw):
    # La usa __main__.py (instancia única) con urllib, sin Origin ni token
    response = raw.get("/health")
    assert response.status_code == 200
    assert response.json() == {"app": "orca"}


def test_head_and_options_are_not_checked(raw):
    assert raw.head("/").status_code != 403
    assert raw.options("/").status_code != 403


# --- Cabeceras de seguridad ---

EXPECTED_HEADERS = {
    "x-content-type-options": "nosniff",
    "content-security-policy": "frame-ancestors 'none'",
    "x-frame-options": "DENY",
    "referrer-policy": "same-origin",
}


def _assert_security_headers(response):
    for name, value in EXPECTED_HEADERS.items():
        assert response.headers.get(name) == value, name


def test_security_headers_on_pages(raw):
    _assert_security_headers(raw.get("/"))
    _assert_security_headers(raw.get("/health"))
    _assert_security_headers(raw.get("/static/css/orca.css"))
    _assert_security_headers(raw.get("/no-existe"))


def test_security_headers_on_error_responses(app, raw):
    _assert_security_headers(raw.post("/projects"))
    _assert_security_headers(TestClient(app, base_url="http://evil.example").get("/"))


def test_referrer_policy_is_not_no_referrer(raw):
    assert raw.get("/").headers["referrer-policy"] != "no-referrer"


def test_csp_has_only_frame_ancestors(raw):
    assert raw.get("/").headers["content-security-policy"] == "frame-ancestors 'none'"


# --- Token en la página ---

def test_token_is_rendered_in_page(app, raw):
    html = raw.get("/").text
    token = app.state.csrf_token
    assert f'<body hx-headers=\'{{"X-CSRF-Token": "{token}"}}\'>' in html
    assert "js:" not in html


def test_token_is_rendered_in_every_full_page(app, tmp_path):
    client = secure_client(app)
    client.post("/projects", data={"name": "P", "target": "10.0.0.1"})
    token = app.state.csrf_token
    for path in ("/", "/projects/1", "/sources", "/no-existe"):
        assert token in client.get(path).text, path


def test_secure_client_works_with_production_defaults(app):
    # El cliente de los tests no relaja nada: solo envía lo que enviaría el navegador
    response = secure_client(app).post("/projects", data={"name": "P", "target": "10.0.0.1"})
    assert response.status_code == 200
    assert _project_names(app) == ["P"]
