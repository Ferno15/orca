"""Generación y guardado de las sugerencias de verificación de la IA local."""

import json

from src.ai.ollama import SCAN_CHAT_OPTIONS, SCAN_TIMEOUT, OllamaError
from src.ai.prompt import (
    SCAN_TOP_FINDINGS,
    SYSTEM_PROMPT,
    SYSTEM_PROMPT_SCAN,
    build_cve_message,
    build_scan_message,
    build_scan_vector,
)
from src.analysis.ranking import rank_findings


def clean_response(text):
    # Quita los marcadores de negrita de Markdown (**) y los espacios de los extremos.
    # No se renderiza Markdown: el texto se muestra siempre escapado.
    return (text or "").replace("**", "").strip()


def cve_message(db, finding):
    # Mensaje user para un finding con CVE (fila de get_cve_findings_detail)
    exploits = db.get_exploits(finding["id"])
    extrainfo = None
    if finding["service_id"] is not None:
        service = db.get_service(finding["service_id"])
        extrainfo = service["extrainfo"] if service is not None else None
    return build_cve_message(finding, exploits, extrainfo)


def save_cve_suggestion(db, finding_id, model, content):
    # Guarda una sugerencia nueva (cada "Regenerar" añade una fila) y devuelve su id
    return db.add_ai_suggestion("cve", model, clean_response(content), finding_id=finding_id)


def latest_cve_suggestion(db, finding_id):
    # La sugerencia más reciente del finding, o None
    return db.get_latest_ai_suggestion(finding_id=finding_id)


def generate_cve_suggestion(db, finding, client):
    # Pide la sugerencia a la IA, la guarda y devuelve la fila guardada.
    # Si Ollama falla, deja pasar la OllamaError (con su mensaje en español).
    content, model = client.chat(SYSTEM_PROMPT, cve_message(db, finding))
    save_cve_suggestion(db, finding["id"], model, content)
    return latest_cve_suggestion(db, finding["id"])


# --- Análisis del objetivo (IA) a nivel de escaneo ---

# Claves del JSON que debe devolver la IA: un texto y tres listas de textos
SCAN_TEXT_KEY = "por_donde_empezar"
SCAN_LIST_KEYS = ("verificacion", "encadenamientos", "escalada")
SCAN_ANALYSIS_KEYS = (SCAN_TEXT_KEY,) + SCAN_LIST_KEYS
# Marca obligatoria de cada hipótesis de escalada
TO_INVESTIGATE = "(a investigar)"


class ScanAnalysisError(OllamaError):
    """La IA ha respondido, pero no con el JSON esperado (se muestra como un fallo de Ollama)."""


def scan_vectors(db, scan_id):
    # Parte de DATOS del análisis (sin IA): el top del ranking (el mismo de la pestaña
    # Ranking, sin falsos positivos ni descartados) con los datos de cada vector.
    # No se guarda: se recalcula cada vez que se muestra.
    findings = {finding["id"]: finding for finding in db.get_cve_findings_detail(scan_id)}
    return [
        build_scan_vector(findings[item["finding_id"]], db.get_exploits(item["finding_id"]),
                          item["score"])
        for item in rank_findings(db, scan_id)[:SCAN_TOP_FINDINGS]
    ]


def scan_message(db, scan_id):
    # Mensaje user (compacto) para la IA con los vectores del escaneo
    return build_scan_message(scan_vectors(db, scan_id))


def _clean_items(items, key):
    # Lista de strings no vacíos, sin ** de Markdown; cualquier otra cosa es inválida
    if not isinstance(items, list) or not all(isinstance(item, str) for item in items):
        raise ScanAnalysisError(
            f"La IA no ha devuelto una lista de textos en \"{key}\". Prueba a regenerar."
        )
    return [text for text in (clean_response(item) for item in items) if text]


def parse_scan_analysis(content):
    # Valida la respuesta de la IA y devuelve {"por_donde_empezar": "...",
    # "verificacion": [...], "encadenamientos": [...], "escalada": [...]}.
    # Si no es un JSON con esa forma, lanza ScanAnalysisError con un motivo legible.
    # Los análisis guardados con un formato anterior también fallan aquí.
    try:
        data = json.loads(content or "")
    except ValueError:
        raise ScanAnalysisError(
            "La IA no ha devuelto un JSON válido. Prueba a regenerar."
        ) from None
    if not isinstance(data, dict) or any(key not in data for key in SCAN_ANALYSIS_KEYS):
        raise ScanAnalysisError(
            "A la respuesta de la IA le faltan campos (por_donde_empezar, verificacion, "
            "encadenamientos y escalada). Prueba a regenerar."
        )
    if not isinstance(data[SCAN_TEXT_KEY], str):
        raise ScanAnalysisError(
            f"La IA no ha devuelto un texto en \"{SCAN_TEXT_KEY}\". Prueba a regenerar."
        )
    analysis = {SCAN_TEXT_KEY: clean_response(data[SCAN_TEXT_KEY])}
    analysis.update({key: _clean_items(data[key], key) for key in SCAN_LIST_KEYS})
    # Cada hipótesis de escalada debe quedar marcada como "a investigar"
    analysis["escalada"] = [
        text if TO_INVESTIGATE in text.lower() else f"{text} {TO_INVESTIGATE}"
        for text in analysis["escalada"]
    ]
    return analysis


def stored_scan_analysis(suggestion):
    # JSON guardado de un análisis -> dict; None si no hay o no se puede leer
    # (por ejemplo, filas antiguas guardadas como texto libre)
    if suggestion is None:
        return None
    try:
        return parse_scan_analysis(suggestion["content"])
    except ScanAnalysisError:
        return None


def save_scan_suggestion(db, scan_id, model, analysis):
    # Guarda un análisis ya validado (dict) como JSON; cada "Regenerar" añade una fila
    content = json.dumps({key: analysis[key] for key in SCAN_ANALYSIS_KEYS},
                         ensure_ascii=False)
    return db.add_ai_suggestion("scan", model, content, scan_id=scan_id)


def latest_scan_suggestion(db, scan_id):
    # El análisis más reciente del escaneo, o None
    return db.get_latest_ai_suggestion(scan_id=scan_id)


def generate_scan_suggestion(db, scan_id, client):
    # Pide el razonamiento a la IA (en JSON), lo valida, lo guarda y devuelve la fila.
    # Si Ollama falla o la respuesta no es válida, deja pasar la OllamaError (o su
    # subclase ScanAnalysisError) con el motivo en español, y no se guarda nada.
    vectors = scan_vectors(db, scan_id)
    if not vectors:
        raise ScanAnalysisError("Este escaneo no tiene vulnerabilidades con CVE que analizar.")
    content, model = client.chat(SYSTEM_PROMPT_SCAN, build_scan_message(vectors),
                                 options=SCAN_CHAT_OPTIONS, timeout=SCAN_TIMEOUT,
                                 response_format="json")
    save_scan_suggestion(db, scan_id, model, parse_scan_analysis(content))
    return latest_scan_suggestion(db, scan_id)
