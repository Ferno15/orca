import json

import httpx
import pytest

from src.ai.ollama import (
    CHAT_OPTIONS,
    SCAN_CHAT_OPTIONS,
    SCAN_TIMEOUT,
    STATUS_TIMEOUT,
    OllamaClient,
    OllamaError,
    OllamaModelNotFoundError,
    OllamaTimeoutError,
    OllamaUnavailableError,
)

URL = "http://ollama.test:11434"


def _client(handler, model="llama3.2:3b", timeout=120):
    # Cliente con un transporte simulado: nunca sale ninguna petición real
    return OllamaClient(URL, model, timeout, transport=httpx.MockTransport(handler))


def _refuse(request):
    raise httpx.ConnectError("[Errno 111] Connection refused", request=request)


def _too_slow(request):
    raise httpx.ReadTimeout("timed out", request=request)


def test_chat_returns_text_and_model():
    # POST /api/chat sin streaming, con las opciones fijadas; devuelve (texto, modelo)
    seen = {}

    def handler(request):
        seen["path"] = request.url.path
        seen["body"] = json.loads(request.content)
        return httpx.Response(200, json={
            "model": "llama3.2:3b",
            "message": {"role": "assistant", "content": "1. ¿Falso positivo?: no se sabe"},
        })

    content, model = _client(handler).chat("sistema", "usuario")

    assert content == "1. ¿Falso positivo?: no se sabe"
    assert model == "llama3.2:3b"
    assert seen["path"] == "/api/chat"
    assert seen["body"]["stream"] is False
    assert seen["body"]["model"] == "llama3.2:3b"
    assert seen["body"]["options"] == CHAT_OPTIONS
    assert seen["body"]["messages"] == [
        {"role": "system", "content": "sistema"},
        {"role": "user", "content": "usuario"},
    ]


def _ok_handler(seen):
    # Respuesta correcta que guarda el cuerpo enviado y el tiempo de lectura usado
    def handler(request):
        seen["body"] = json.loads(request.content)
        seen["read_timeout"] = request.extensions["timeout"]["read"]
        return httpx.Response(200, json={"model": "m", "message": {"content": "ok"}})

    return handler


def test_chat_without_overrides_uses_defaults():
    # Sin options ni timeout: CHAT_OPTIONS y el timeout del cliente (flujo CVE)
    seen = {}
    _client(_ok_handler(seen), timeout=90).chat("s", "u")

    assert seen["body"]["options"] == CHAT_OPTIONS
    assert seen["read_timeout"] == 90
    assert "format" not in seen["body"]


def test_chat_json_format_adds_format_to_payload():
    seen = {}
    _client(_ok_handler(seen)).chat("s", "u", response_format="json")

    assert seen["body"]["format"] == "json"
    assert seen["body"]["options"] == CHAT_OPTIONS


def test_chat_with_overrides_uses_them():
    seen = {}
    _client(_ok_handler(seen), timeout=90).chat("s", "u", options=SCAN_CHAT_OPTIONS,
                                                timeout=SCAN_TIMEOUT)

    assert seen["body"]["options"] == SCAN_CHAT_OPTIONS
    assert seen["read_timeout"] == SCAN_TIMEOUT


def test_timeout_override_appears_in_error():
    with pytest.raises(OllamaTimeoutError) as error:
        _client(_too_slow, timeout=90).chat("s", "u", timeout=SCAN_TIMEOUT)
    assert f"ha tardado más de {SCAN_TIMEOUT} s" in str(error.value)


def test_scan_options_keep_cve_options_unchanged():
    assert CHAT_OPTIONS == {"temperature": 0.2, "num_predict": 400, "num_ctx": 4096}
    assert SCAN_CHAT_OPTIONS == {"temperature": 0.2, "num_predict": 800, "num_ctx": 4096}
    assert SCAN_TIMEOUT == 180


def test_connection_refused_is_translated():
    with pytest.raises(OllamaUnavailableError) as error:
        _client(_refuse).chat("s", "u")
    assert f"Ollama no responde en {URL}" in str(error.value)


def test_model_not_installed_is_translated():
    def handler(request):
        return httpx.Response(404, json={
            "error": "model 'llama3.2:3b' not found, try pulling it first"})

    with pytest.raises(OllamaModelNotFoundError) as error:
        _client(handler).chat("s", "u")
    assert "El modelo llama3.2:3b no está instalado" in str(error.value)
    assert "ollama pull llama3.2:3b" in str(error.value)


def test_timeout_is_translated():
    with pytest.raises(OllamaTimeoutError) as error:
        _client(_too_slow, timeout=90).chat("s", "u")
    assert "ha tardado más de 90 s" in str(error.value)


def test_other_http_error_is_translated():
    def handler(request):
        return httpx.Response(500, json={"error": "out of memory"})

    with pytest.raises(OllamaError) as error:
        _client(handler).chat("s", "u")
    assert not isinstance(error.value, (OllamaUnavailableError, OllamaModelNotFoundError,
                                        OllamaTimeoutError))
    assert "HTTP 500" in str(error.value)
    assert "out of memory" in str(error.value)


def test_empty_response_is_an_error():
    def handler(request):
        return httpx.Response(200, json={"model": "x", "message": {"content": "  "}})

    with pytest.raises(OllamaError):
        _client(handler).chat("s", "u")


def test_status_available_with_short_timeout():
    # GET /api/tags con un tiempo de espera corto; el modelo está instalado
    seen = {}

    def handler(request):
        seen["path"] = request.url.path
        seen["timeout"] = request.extensions.get("timeout")
        return httpx.Response(200, json={"models": [{"name": "llama3.2:3b"},
                                                    {"name": "mistral:7b"}]})

    status = _client(handler).status()

    assert status["available"] is True
    assert status["model"] == "llama3.2:3b"
    assert status["url"] == URL
    assert seen["path"] == "/api/tags"
    assert seen["timeout"]["read"] == STATUS_TIMEOUT


def test_status_model_without_tag_matches_latest():
    def handler(request):
        return httpx.Response(200, json={"models": [{"name": "llama3.2:latest"}]})

    assert _client(handler, model="llama3.2").status()["available"] is True


def test_status_model_not_installed():
    def handler(request):
        return httpx.Response(200, json={"models": [{"name": "mistral:7b"}]})

    status = _client(handler).status()

    assert status["available"] is False
    assert status["running"] is True
    assert "no está instalado" in status["reason"]


def test_status_connection_refused_does_not_raise():
    status = _client(_refuse).status()

    assert status["available"] is False
    assert status["running"] is False
    assert f"no responde en {URL}" in status["reason"]


def test_status_timeout_does_not_raise():
    status = _client(_too_slow).status()

    assert status["available"] is False
    assert f"no ha respondido en {STATUS_TIMEOUT} s" in status["reason"]


def test_default_model_is_qwen():
    # Sin indicar modelo (ni ORCA_OLLAMA_MODEL), el cliente usa qwen2.5:7b
    assert OllamaClient().model == "qwen2.5:7b"
