"""Web: etiquetas de fase del ataque (MITRE ATT&CK) en ranking, detalle y análisis."""

import re

import pytest
from tests.web_client import secure_client

from src.ai.suggestions import scan_message
from src.db.database import Database
from src.web.app import create_app
from tests.ai_fakes import FakeAIClient

HTMX = {"HX-Request": "true"}
NOTE = "Clasificación orientativa por tipo de exploit (MITRE ATT&amp;CK)"


@pytest.fixture
def env(tmp_path):
    # Escaneo con tres CVE: una con exploit remote, otra con exploit dos y otra sin exploits
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    db_path = tmp_path / "orca.db"
    app = create_app(db_path, data_dir=data_dir, scans_dir=tmp_path / "scans",
                     ai_client=FakeAIClient())
    db = Database(db_path)
    try:
        project_id = db.add_project("Laboratorio", "10.0.0.5")
        scan_id = db.add_scan(project_id, "completo")
        host_id = db.add_host(scan_id, "10.0.0.5")
        port_id = db.add_port(host_id, 80, "tcp", "open")
        service_id = db.add_service(port_id, "http", "Apache httpd", "2.4.49")
        ids = {}
        for cve, cvss in (("CVE-2021-41773", 9.8), ("CVE-2020-1111", 7.5),
                          ("CVE-2019-2222", 5.0)):
            ids[cve] = db.add_finding(host_id, service_id=service_id, title=cve,
                                      severity="high", cve_id=cve, cvss=cvss)
        db.add_exploit(ids["CVE-2021-41773"], 50383, title="RCE", type="remote", verified=1)
        db.add_exploit(ids["CVE-2020-1111"], 40000, title="Crash", type="dos", verified=0)
    finally:
        db.close()
    return {
        "client": secure_client(app),
        "db_path": db_path,
        "project_id": project_id,
        "scan_id": scan_id,
        "ids": ids,
        "base": f"/projects/{project_id}/scans/{scan_id}",
    }


def _row(html, cve):
    # HTML de la fila del ranking de una CVE
    match = re.search(r'<tr[^>]*data-cve="' + re.escape(cve) + r'".*?</tr>', html, re.S)
    assert match, cve
    return match.group(0)


def _detail(env, cve):
    return env["client"].get(
        f"/projects/{env['project_id']}/findings/{env['ids'][cve]}").text


def test_ranking_rows_show_phases(env):
    html = env["client"].get(env["base"] + "/ranking", headers=HTMX).text

    assert "Fase del ataque" in html
    assert html.count(NOTE) == 1

    remote = _row(html, "CVE-2021-41773")
    assert "attack-initial-access" in remote
    assert ">Acceso inicial</a>" in remote
    assert 'href="https://attack.mitre.org/techniques/T1190/"' in remote
    assert 'href="https://attack.mitre.org/tactics/TA0001/"' in remote
    assert ">T1190</a>" in remote

    dos = _row(html, "CVE-2020-1111")
    assert "attack-impact" in dos
    assert "no probar sin permiso" in dos
    assert 'href="https://attack.mitre.org/techniques/T1499/"' in dos

    assert "attack-badge" not in _row(html, "CVE-2019-2222")


def test_detail_panel_shows_phase(env):
    html = _detail(env, "CVE-2021-41773")

    assert "<h3>Fase del ataque</h3>" in html
    assert "attack-initial-access" in html
    assert 'href="https://attack.mitre.org/techniques/T1190/"' in html
    assert NOTE in html
    # Enlaces externos con el mismo patrón que NVD/vulners
    assert 'target="_blank" rel="noopener noreferrer"' in html


def test_detail_panel_dos_shows_warning(env):
    html = _detail(env, "CVE-2020-1111")

    assert "attack-impact" in html
    assert "no probar sin permiso" in html


def test_detail_panel_without_exploits_has_no_badge(env):
    html = _detail(env, "CVE-2019-2222")

    assert "attack-badge" not in html
    assert "no se puede clasificar" in html


def test_analysis_vectors_show_phases(env):
    html = env["client"].get(env["base"] + "/summary", headers=HTMX).text
    section = html[html.index('id="ai-scan-analysis"'):]

    assert section.count(NOTE) == 1
    assert "attack-initial-access" in section
    assert "attack-impact" in section
    assert "no probar sin permiso" in section


def test_message_to_llm_has_no_phases(env):
    db = Database(env["db_path"])
    try:
        message = scan_message(db, env["scan_id"])
    finally:
        db.close()

    assert "CVE-2021-41773" in message
    for text in ("Acceso inicial", "Impacto", "T1190", "T1499", "TA0001", "attack.mitre.org",
                 "ATT&CK", "no probar sin permiso"):
        assert text not in message


def test_no_inline_javascript_in_badges(env):
    html = env["client"].get(env["base"] + "/ranking", headers=HTMX).text
    badges = re.findall(r'<span class="attack-badges">.*?</span>\s*</span>', html, re.S)

    assert badges
    for badge in badges:
        assert "onclick" not in badge and "javascript:" not in badge
