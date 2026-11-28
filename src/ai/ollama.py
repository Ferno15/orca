"""Cliente mínimo de la API HTTP de Ollama (IA local)."""

import httpx

# Valores por defecto (create_app los sustituye por los de las variables de entorno)
DEFAULT_URL = "http://127.0.0.1:11434"
DEFAULT_MODEL = "llama3.2:3b"
DEFAULT_TIMEOUT = 120

# Tiempo máximo para comprobar el estado (página "Fuentes de datos") y para conectar
STATUS_TIMEOUT = 3

# Opciones de generación: respuestas cortas y poco creativas
CHAT_OPTIONS = {"temperature": 0.2, "num_predict": 400, "num_ctx": 2048}

# Análisis del objetivo (escaneo): la IA solo devuelve un JSON corto, pero el mensaje
# system es largo, así que necesita más contexto que el de CVE (con 2048 Ollama
# descartaba el principio, es decir, el mensaje system). Valores de partida: hay que
# medirlos con el modelo real.
SCAN_CHAT_OPTIONS = {"temperature": 0.2, "num_predict": 800, "num_ctx": 4096}
SCAN_TIMEOUT = 180


class OllamaError(Exception):
    """Error al hablar con Ollama; el mensaje (en español) se muestra en la interfaz."""


class OllamaUnavailableError(OllamaError):
    """Ollama no responde (conexión rechazada o inalcanzable)."""


class OllamaModelNotFoundError(OllamaError):
    """El modelo configurado no está instalado en Ollama."""


class OllamaTimeoutError(OllamaError):
    """Ollama ha tardado más del tiempo de espera configurado."""


def _seconds(value):
    # 120.0 -> "120"; 2.5 -> "2.5"
    return f"{value:g}"


class OllamaClient:
    def __init__(self, url=DEFAULT_URL, model=DEFAULT_MODEL, timeout=DEFAULT_TIMEOUT,
                 transport=None):
        # transport es para los tests (httpx.MockTransport): en uso normal, None
        self.url = url.rstrip("/")
        self.model = model
        self.timeout = timeout
        self._transport = transport

    def _unavailable(self):
        return OllamaUnavailableError(
            f"Ollama no responde en {self.url}. Comprueba que está en marcha (ollama serve)."
        )

    def _model_not_found(self):
        return OllamaModelNotFoundError(
            f"El modelo {self.model} no está instalado en Ollama. "
            f"Descárgalo con: ollama pull {self.model}"
        )

    def _request(self, method, path, timeout, **kwargs):
        # Hace la petición y traduce los fallos de red a excepciones propias.
        # La conexión tiene un límite corto: si Ollama no está, se sabe enseguida.
        limits = httpx.Timeout(timeout, connect=min(timeout, STATUS_TIMEOUT))
        try:
            with httpx.Client(base_url=self.url, timeout=limits,
                              transport=self._transport) as client:
                return client.request(method, path, **kwargs)
        except (httpx.ConnectError, httpx.ConnectTimeout):
            raise self._unavailable() from None
        except httpx.TimeoutException:
            raise OllamaTimeoutError(
                f"Ollama ha tardado más de {_seconds(timeout)} s en responder."
            ) from None
        except httpx.HTTPError as error:
            raise OllamaError(f"Error al comunicarse con Ollama en {self.url}: {error}") from None

    @staticmethod
    def _json(response):
        try:
            return response.json()
        except ValueError:
            raise OllamaError("Ollama ha devuelto una respuesta que no es JSON.") from None

    @staticmethod
    def _error_text(response):
        # Texto del campo "error" de Ollama (recortado), o el cuerpo
        try:
            data = response.json()
            text = data.get("error") if isinstance(data, dict) else None
        except ValueError:
            text = None
        return str(text or response.text or "")[:200]

    def chat(self, system, user, options=None, timeout=None, response_format=None):
        # Envía la conversación (sin streaming) y devuelve (texto, modelo).
        # options y timeout sustituyen a CHAT_OPTIONS y self.timeout si se pasan;
        # response_format="json" hace que Ollama fuerce una respuesta JSON válida.
        timeout = timeout or self.timeout
        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "stream": False,
            "options": options or CHAT_OPTIONS,
        }
        if response_format == "json":
            payload["format"] = "json"
        response = self._request("POST", "/api/chat", timeout, json=payload)

        if response.status_code == 404:
            # Ollama responde 404 con "model '...' not found" si no está descargado
            raise self._model_not_found()
        if response.status_code != 200:
            raise OllamaError(
                f"Ollama ha devuelto un error (HTTP {response.status_code}): "
                f"{self._error_text(response)}"
            )

        data = self._json(response)
        message = data.get("message") if isinstance(data, dict) else None
        content = message.get("content") if isinstance(message, dict) else None
        if not isinstance(content, str) or not content.strip():
            raise OllamaError("Ollama ha devuelto una respuesta vacía.")
        return content, str(data.get("model") or self.model)

    def _model_installed(self, data):
        # Si el modelo configurado no lleva etiqueta, Ollama lo instala como ":latest"
        wanted = {self.model}
        if ":" not in self.model:
            wanted.add(f"{self.model}:latest")
        models = data.get("models") if isinstance(data, dict) else None
        names = set()
        for item in models or []:
            if isinstance(item, dict):
                names.update(str(item.get(key)) for key in ("name", "model") if item.get(key))
        return bool(wanted & names)

    def status(self):
        # Comprueba (en STATUS_TIMEOUT s como mucho) si Ollama responde y si el modelo
        # está instalado. Nunca lanza excepciones: el motivo va en "reason".
        result = {
            "available": False,
            "running": False,
            "model_installed": False,
            "reason": None,
            "model": self.model,
            "url": self.url,
        }
        try:
            response = self._request("GET", "/api/tags", STATUS_TIMEOUT)
            if response.status_code != 200:
                raise OllamaError(
                    f"Ollama ha devuelto un error (HTTP {response.status_code}): "
                    f"{self._error_text(response)}"
                )
            data = self._json(response)
        except OllamaTimeoutError:
            result["reason"] = f"Ollama no ha respondido en {STATUS_TIMEOUT} s ({self.url})."
            return result
        except OllamaError as error:
            result["reason"] = str(error)
            return result

        result["running"] = True
        if not self._model_installed(data):
            result["reason"] = str(self._model_not_found())
            return result
        result["model_installed"] = True
        result["available"] = True
        return result
