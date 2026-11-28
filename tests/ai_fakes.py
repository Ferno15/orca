"""Cliente de IA falso para los tests (nunca se llama a Ollama real)."""


class FakeAIClient:
    def __init__(self, responses=("Sugerencia de prueba",), error=None, status=None,
                 model="modelo-falso", url="http://ollama.test:11434", timeout=120):
        # responses: textos que devuelve chat() en orden (el último se repite)
        # error: excepción que lanza chat(); status: lo que devuelve status()
        self.responses = list(responses)
        self.error = error
        self._status = status
        self.model = model
        self.url = url
        self.timeout = timeout
        self.calls = []

    def chat(self, system, user, options=None, timeout=None, response_format=None):
        self.calls.append({"system": system, "user": user, "options": options,
                           "timeout": timeout, "response_format": response_format})
        if self.error is not None:
            raise self.error
        content = self.responses.pop(0) if len(self.responses) > 1 else self.responses[0]
        return content, self.model

    def status(self):
        if self._status is not None:
            return self._status
        return {"available": True, "running": True, "model_installed": True,
                "reason": None, "model": self.model, "url": self.url}
