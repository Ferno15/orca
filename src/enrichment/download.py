"""Descarga segura de archivos de datos para el enriquecimiento."""

import os
import shutil
import tempfile
import urllib.request
from pathlib import Path


def download_file(url, dest_path, timeout=60):
    # Descarga url y la deja en dest_path; devuelve la ruta
    dest_path = Path(dest_path)
    dest_path.parent.mkdir(parents=True, exist_ok=True)

    # Se escribe en un temporal de la misma carpeta y se renombra al final,
    # para no dejar nunca un archivo a medias si la descarga falla
    fd, tmp_name = tempfile.mkstemp(
        dir=dest_path.parent, prefix=dest_path.name + ".", suffix=".tmp"
    )
    try:
        with os.fdopen(fd, "wb") as tmp_file:
            with urllib.request.urlopen(url, timeout=timeout) as response:
                shutil.copyfileobj(response, tmp_file)
        os.replace(tmp_name, dest_path)
    except BaseException:
        # Si algo falla, se borra el temporal y se mantiene el archivo anterior
        if os.path.exists(tmp_name):
            os.remove(tmp_name)
        raise

    return dest_path
