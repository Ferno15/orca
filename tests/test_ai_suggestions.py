import sqlite3

import pytest

from src.ai.prompt import SYSTEM_PROMPT
from src.ai.suggestions import (
    clean_response,
    generate_cve_suggestion,
    latest_cve_suggestion,
    save_cve_suggestion,
)
from src.db.database import Database
from tests.ai_fakes import FakeAIClient


@pytest.fixture
def db():
    database = Database(":memory:")
    database.init_db()
    yield database
    database.close()


@pytest.fixture
def finding(db):
    # Finding con CVE sobre OpenSSH en el 22/tcp (fila de get_cve_findings_detail)
    project_id = db.add_project("Laboratorio", "10.0.0.5")
    scan_id = db.add_scan(project_id, "completo")
    host_id = db.add_host(scan_id, "10.0.0.5")
    port_id = db.add_port(host_id, 22, "tcp", "open")
    service_id = db.add_service(port_id, "ssh", "OpenSSH", "7.2p2 Ubuntu 4ubuntu2.10",
                                extrainfo="Ubuntu Linux; protocol 2.0")
    db.add_finding(host_id, service_id=service_id, title="CVE-2016-6210",
                   severity="medium", source="nmap-vulners", cve_id="CVE-2016-6210",
                   cvss=5.9)
    return db.get_cve_findings_detail(scan_id)[0]


def _count(db):
    return db.conn.execute("SELECT COUNT(*) FROM ai_suggestion").fetchone()[0]


def test_save_and_read_suggestion(db, finding):
    assert latest_cve_suggestion(db, finding["id"]) is None

    save_cve_suggestion(db, finding["id"], "llama3.2:3b", "Primera sugerencia")

    suggestion = latest_cve_suggestion(db, finding["id"])
    assert suggestion["content"] == "Primera sugerencia"
    assert suggestion["model"] == "llama3.2:3b"
    assert suggestion["kind"] == "cve"
    assert suggestion["created_at"]


def test_regenerate_adds_row_and_reads_latest(db, finding):
    # Cada regeneración inserta una fila nueva; se lee la más reciente
    save_cve_suggestion(db, finding["id"], "llama3.2:3b", "Primera")
    save_cve_suggestion(db, finding["id"], "llama3.2:3b", "Segunda")

    assert _count(db) == 2
    assert latest_cve_suggestion(db, finding["id"])["content"] == "Segunda"


def test_bold_markers_are_removed():
    assert clean_response("  **1. ¿Falso positivo?:** quizá  \n") == "1. ¿Falso positivo?: quizá"


def test_generate_uses_prompt_and_saves(db, finding):
    # generate_cve_suggestion envía el system fijo y los datos (con extrainfo del
    # servicio) y guarda la respuesta limpia
    client = FakeAIClient(responses=["**4. Prioridad**: media"])

    suggestion = generate_cve_suggestion(db, finding, client)

    assert suggestion["content"] == "4. Prioridad: media"
    assert suggestion["model"] == "modelo-falso"
    assert client.calls[0]["system"] == SYSTEM_PROMPT
    # El flujo CVE no cambia: sin options ni timeout propios
    assert client.calls[0]["options"] is None
    assert client.calls[0]["timeout"] is None
    assert client.calls[0]["response_format"] is None
    assert "CVE: CVE-2016-6210" in client.calls[0]["user"]
    assert "información adicional: Ubuntu Linux; protocol 2.0" in client.calls[0]["user"]


def test_kind_is_checked(db, finding):
    # kind solo 'cve' o 'scan', y cada uno con su referencia
    with pytest.raises(sqlite3.IntegrityError):
        db.add_ai_suggestion("otro", "m", "c", finding_id=finding["id"])
    with pytest.raises(sqlite3.IntegrityError):
        db.add_ai_suggestion("cve", "m", "c")


def test_table_is_created_in_existing_database(db):
    # Una BD antigua sin la tabla la recibe al volver a ejecutar init_db
    db.conn.execute("DROP TABLE ai_suggestion")
    db.conn.commit()

    db.init_db()

    tables = {row["name"] for row in
              db.conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    assert "ai_suggestion" in tables
