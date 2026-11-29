import shutil
import threading
import time
from pathlib import Path

import pytest
from tests.web_client import secure_client

from src.db.database import Database
from src.web.app import create_app

VULNERS_XML = Path(__file__).resolve().parent / "data" / "nmap_vulners_sample.xml"


def _fake_runner(cmd, timeout):
    # Runner falso: no lanza Nmap, copia el XML de ejemplo a la ruta de -oX
    shutil.copy(VULNERS_XML, cmd[cmd.index("-oX") + 1])


@pytest.fixture
def paths(tmp_path):
    # Rutas temporales: base de datos, fuentes de datos (vacía) y XML de escaneos
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    return {
        "db": tmp_path / "orca.db",
        "data": data_dir,
        "scans": tmp_path / "scans",
    }


def _make_client(paths, runner):
    # Cliente de pruebas con la aplicación configurada para no lanzar Nmap
    app = create_app(paths["db"], data_dir=paths["data"], scans_dir=paths["scans"],
                     nmap_runner=runner)
    return secure_client(app)


def _add_project(db_path):
    # Crea un proyecto y devuelve su id
    db = Database(db_path)
    try:
        return db.add_project("Laboratorio", "scanme.nmap.org")
    finally:
        db.close()


def _scan_count(db_path, project_id):
    # Número de escaneos guardados del proyecto
    db = Database(db_path)
    try:
        return len(db.get_scans(project_id))
    finally:
        db.close()


def _wait_until_finished(client, project_id, timeout=10):
    # Espera (bucle corto) a que el escaneo en segundo plano termine; devuelve su estado
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        job = client.app.state.scan_jobs.get(project_id)
        if job is not None and job["status"] != "running":
            return job
        time.sleep(0.05)
    pytest.fail("El escaneo no ha terminado a tiempo")


def test_scan_without_authorization_is_rejected(paths):
    # Sin la casilla de autorización: 422, error junto a la casilla y ningún escaneo
    client = _make_client(paths, _fake_runner)
    project_id = _add_project(paths["db"])

    response = client.post(f"/projects/{project_id}/scans",
                           data={"level": "completo", "ports": "top1000"})

    assert response.status_code == 422
    assert "Debes confirmar que tienes autorización" in response.text
    assert client.app.state.scan_jobs.get(project_id) is None
    assert _scan_count(paths["db"], project_id) == 0


def test_scan_with_authorization_completes(paths):
    # Con autorización el escaneo termina, aparece en la lista con 4 CVE y el XML se conserva
    client = _make_client(paths, _fake_runner)
    project_id = _add_project(paths["db"])

    response = client.post(f"/projects/{project_id}/scans",
                           data={"level": "completo", "ports": "top1000", "authorized": "yes"})
    assert response.status_code == 200

    job = _wait_until_finished(client, project_id)
    assert job["status"] == "done", job["message"]
    assert job["cve_count"] == 4

    page = client.get(f"/projects/{project_id}").text
    assert "Nivel 2 · Barrido completo" in page
    assert '<td class="num scan-cves">4</td>' in page
    assert "Escaneo completado: 4 CVE" in page

    xml_files = list((paths["scans"] / str(project_id)).glob("*.xml"))
    assert len(xml_files) == 1


def test_second_scan_while_running_is_rejected(paths):
    # Mientras un escaneo está en curso, un segundo POST se rechaza
    release = threading.Event()

    def blocking_runner(cmd, timeout):
        # Espera a que el test lo libere y después copia el XML de ejemplo
        release.wait(10)
        _fake_runner(cmd, timeout)

    client = _make_client(paths, blocking_runner)
    project_id = _add_project(paths["db"])
    data = {"level": "completo", "ports": "top1000", "authorized": "yes"}

    try:
        assert client.post(f"/projects/{project_id}/scans", data=data).status_code == 200
        assert client.app.state.scan_jobs.is_running(project_id)

        second = client.post(f"/projects/{project_id}/scans", data=data)
        assert second.status_code == 409
        assert "Ya hay un escaneo en curso" in second.text
    finally:
        release.set()

    _wait_until_finished(client, project_id)
    assert _scan_count(paths["db"], project_id) == 1


def test_sentinel_disabled_without_scans(paths):
    # Sin escaneos, el Nivel 1 aparece desactivado con una explicación
    client = _make_client(paths, _fake_runner)
    project_id = _add_project(paths["db"])

    page = client.get(f"/projects/{project_id}").text

    assert 'value="ligero" disabled' in page
    assert "todavía no hay escaneos" in page


def test_missing_project_returns_404(paths):
    # Un proyecto que no existe devuelve 404
    client = _make_client(paths, _fake_runner)

    assert client.get("/projects/999").status_code == 404
