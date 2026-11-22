"""Arranque de la interfaz web de ORCA: python -m src.web"""

import json
import socket
import threading
import time
import urllib.request
import webbrowser
from pathlib import Path

import uvicorn

from src.web.app import DEFAULT_DB_PATH, create_app

# Solo se escucha en local: la interfaz nunca debe quedar expuesta en la red
HOST = "127.0.0.1"
DEFAULT_PORT = 8765

# Archivo con el puerto de la instancia en marcha (para no arrancar dos)
PORT_FILE = Path.home() / ".orca" / "orca.port"


def _bind_socket(host, port):
    # Abre el socket en el puerto indicado; si está ocupado, en uno libre que elija el sistema
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind((host, port))
    except OSError:
        sock.close()
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind((host, 0))
    return sock


def _open_browser_when_ready(server, url, timeout=30):
    # Espera a que uvicorn esté listo y abre el navegador por defecto
    deadline = time.monotonic() + timeout
    while not server.started:
        if server.should_exit or time.monotonic() > deadline:
            return
        time.sleep(0.1)
    webbrowser.open(url)


def _running_instance_url():
    # URL de un ORCA que ya esté en marcha (según PORT_FILE y /health), o None
    try:
        port = int(PORT_FILE.read_text(encoding="utf-8").strip())
        url = f"http://{HOST}:{port}/"
        with urllib.request.urlopen(url + "health", timeout=2) as response:
            if json.load(response) == {"app": "orca"}:
                return url
    except Exception:  # noqa: BLE001 - sin archivo, puerto inválido o sin respuesta: se ignora
        return None
    return None


def _remove_port_file(port):
    # Borra PORT_FILE solo si sigue siendo el de esta instancia
    try:
        if PORT_FILE.read_text(encoding="utf-8").strip() == str(port):
            PORT_FILE.unlink()
    except OSError:
        pass


def main(db_path=DEFAULT_DB_PATH):
    # Si ya hay un ORCA escuchando, solo se abre el navegador en él
    running_url = _running_instance_url()
    if running_url:
        print(f"ORCA ya está en marcha en {running_url}; se abre en el navegador.")
        webbrowser.open(running_url)
        return

    app = create_app(db_path)

    # El socket se abre aquí y se le pasa a uvicorn, así el puerto elegido no se
    # lo puede quitar otro proceso entre comprobarlo y usarlo
    sock = _bind_socket(HOST, DEFAULT_PORT)
    port = sock.getsockname()[1]
    url = f"http://{HOST}:{port}/"

    config = uvicorn.Config(app, host=HOST, port=port, log_level="info")
    server = uvicorn.Server(config)
    # El botón "Cerrar ORCA" detiene este servidor (POST /shutdown)
    app.state.server = server

    threading.Thread(
        target=_open_browser_when_ready, args=(server, url), daemon=True
    ).start()

    PORT_FILE.parent.mkdir(parents=True, exist_ok=True)
    PORT_FILE.write_text(str(port), encoding="utf-8")
    print(f"ORCA disponible en {url} (Ctrl+C para salir)")
    try:
        server.run(sockets=[sock])
    finally:
        _remove_port_file(port)


if __name__ == "__main__":
    main()
