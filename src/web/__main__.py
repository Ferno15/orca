"""Arranque de la interfaz web de ORCA: python -m src.web"""

import socket
import threading
import time
import webbrowser

import uvicorn

from src.web.app import DEFAULT_DB_PATH, create_app

# Solo se escucha en local: la interfaz nunca debe quedar expuesta en la red
HOST = "127.0.0.1"
DEFAULT_PORT = 8765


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


def main(db_path=DEFAULT_DB_PATH):
    app = create_app(db_path)

    # El socket se abre aquí y se le pasa a uvicorn, así el puerto elegido no se
    # lo puede quitar otro proceso entre comprobarlo y usarlo
    sock = _bind_socket(HOST, DEFAULT_PORT)
    port = sock.getsockname()[1]
    url = f"http://{HOST}:{port}/"

    config = uvicorn.Config(app, host=HOST, port=port, log_level="info")
    server = uvicorn.Server(config)

    threading.Thread(
        target=_open_browser_when_ready, args=(server, url), daemon=True
    ).start()

    print(f"ORCA disponible en {url} (Ctrl+C para salir)")
    server.run(sockets=[sock])


if __name__ == "__main__":
    main()
