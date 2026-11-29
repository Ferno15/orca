"""Cliente de pruebas que se comporta como el navegador con la propia ORCA abierta.

La aplicación mantiene sus valores de producción (Host permitido solo 127.0.0.1 y
localhost, origen propio y token CSRF obligatorios); es el cliente el que envía por
defecto un Host permitido, un Origin válido y el token de la instancia.
"""

from fastapi.testclient import TestClient

# Origen con el que el cliente "abre" ORCA (Host 127.0.0.1:8765)
BASE_URL = "http://127.0.0.1:8765"


def secure_client(app, **kwargs):
    # TestClient con Host, Origin y X-CSRF-Token correctos en todas sus peticiones
    headers = {"Origin": BASE_URL, "X-CSRF-Token": app.state.csrf_token}
    headers.update(kwargs.pop("headers", {}))
    return TestClient(app, base_url=BASE_URL, headers=headers, **kwargs)
