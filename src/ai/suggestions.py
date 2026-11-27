"""Generación y guardado de las sugerencias de verificación de la IA local."""

from src.ai.prompt import SYSTEM_PROMPT, build_cve_message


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
