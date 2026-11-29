"""Bastionado mínimo de la interfaz web de ORCA.

ORCA escucha solo en 127.0.0.1 y no tiene login, pero el navegador del auditor puede
visitar webs maliciosas mientras ORCA está abierto. Estos middlewares protegen contra:

- DNS rebinding: un dominio del atacante que resuelve a 127.0.0.1 llega con su propio
  nombre en la cabecera Host -> solo se aceptan los nombres permitidos (400 si no).
- CSRF: una web ajena puede enviar POST a ORCA (lanzar escaneos, cerrar ORCA...). En los
  métodos que cambian estado se exige un origen propio (Origin/Referer, Sec-Fetch-Site)
  y además el token de la instancia en la cabecera X-CSRF-Token (403 si no).
- Clickjacking y "sniffing" de tipos: cabeceras de seguridad en todas las respuestas.
"""

import secrets
from urllib.parse import urlsplit

from starlette.datastructures import Headers, MutableHeaders
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.responses import PlainTextResponse

# Nombres de host permitidos por defecto (producción): solo la propia máquina
DEFAULT_ALLOWED_HOSTS = ("127.0.0.1", "localhost")

# Cabecera en la que HTMX envía el token (la fija base.html con hx-headers)
CSRF_HEADER = "X-CSRF-Token"

# Métodos que cambian estado: son los únicos que se comprueban
UNSAFE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

# Cabeceras que se añaden a todas las respuestas. Referrer-Policy NO puede ser
# "no-referrer": con ella el navegador manda "Origin: null" también en los POST del
# mismo origen y la comprobación de origen bloquearía a la propia aplicación.
SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    # Solo esta directiva por ahora: la CSP completa (script-src...) queda para más adelante
    "Content-Security-Policy": "frame-ancestors 'none'",
    # Equivalente para navegadores antiguos que no entienden frame-ancestors
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "same-origin",
}

# Mensajes de error (breves, sin detalles internos)
HOST_ERROR = ("Petición rechazada: nombre de host no permitido. "
              "Abre ORCA desde 127.0.0.1 o localhost.")
ORIGIN_ERROR = "Petición rechazada: la petición no procede de la propia ORCA."
TOKEN_ERROR = ("Petición rechazada: falta el token de seguridad o no es válido. "
               "Recarga la página e inténtalo de nuevo.")


def new_csrf_token():
    # Token aleatorio de la instancia (se genera una vez en create_app)
    return secrets.token_urlsafe(32)


def _forbidden(message, status_code=403):
    return PlainTextResponse(message, status_code=status_code)


class SpanishTrustedHostMiddleware(TrustedHostMiddleware):
    """TrustedHostMiddleware de Starlette con el mensaje de error en español.

    El rechazo se adelanta aquí con la misma regla que usa Starlette (nombre exacto o
    comodín "*."); lo que pasa este filtro lo vuelve a validar Starlette.
    """

    def __init__(self, app, allowed_hosts):
        super().__init__(app, allowed_hosts=list(allowed_hosts), www_redirect=False)

    def _host_allowed(self, scope):
        if self.allow_any:
            return True
        host = Headers(scope=scope).get("host", "").split(":")[0]
        return any(
            host == pattern or (pattern.startswith("*") and host.endswith(pattern[1:]))
            for pattern in self.allowed_hosts
        )

    async def __call__(self, scope, receive, send):
        if scope["type"] in ("http", "websocket") and not self._host_allowed(scope):
            await _forbidden(HOST_ERROR, status_code=400)(scope, receive, send)
            return
        await super().__call__(scope, receive, send)


def _request_origin(scope, headers):
    # Origen de la propia petición: esquema://host[:puerto], con el Host ya validado
    return f"{scope.get('scheme', 'http')}://{headers.get('host', '')}".lower()


def _referer_origin(referer):
    # Origen (esquema://host[:puerto]) de un Referer; None si no se puede extraer
    try:
        parts = urlsplit(referer)
    except ValueError:
        return None
    if not parts.scheme or not parts.netloc or "@" in parts.netloc:
        return None
    return f"{parts.scheme}://{parts.netloc}".lower()


def _origin_ok(scope, headers):
    # Capa 1: la petición debe venir del mismo origen que ORCA
    if headers.get("sec-fetch-site", "").lower() == "cross-site":
        return False
    expected = _request_origin(scope, headers)
    origin = headers.get("origin")
    if origin is not None:
        # "null" (iframes con sandbox, file://, redirecciones...) nunca coincide
        return origin.strip().lower() == expected
    referer = headers.get("referer")
    if not referer:
        return False
    return _referer_origin(referer) == expected


def _token_ok(headers, expected_token):
    # Capa 2: el token de la cabecera debe ser el de esta instancia
    token = headers.get(CSRF_HEADER)
    if not token:
        return False
    # Starlette decodifica las cabeceras en latin-1: así se vuelven a bytes sin fallos
    return secrets.compare_digest(token.encode("latin-1"), expected_token.encode("latin-1"))


class CSRFMiddleware:
    """Rechaza (403) los métodos que cambian estado sin origen propio y sin token.

    GET, HEAD y OPTIONS no se comprueban: en ORCA ninguno cambia estado.
    """

    def __init__(self, app, token):
        self.app = app
        self.token = token

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and scope["method"].upper() in UNSAFE_METHODS:
            headers = Headers(scope=scope)
            if not _origin_ok(scope, headers):
                await _forbidden(ORIGIN_ERROR)(scope, receive, send)
                return
            if not _token_ok(headers, self.token):
                await _forbidden(TOKEN_ERROR)(scope, receive, send)
                return
        await self.app(scope, receive, send)


class SecurityHeadersMiddleware:
    """Añade SECURITY_HEADERS a todas las respuestas HTTP (también a las de error)."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message):
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                for name, value in SECURITY_HEADERS.items():
                    headers[name] = value
            await send(message)

        await self.app(scope, receive, send_with_headers)
