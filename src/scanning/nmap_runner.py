"""Construcción y ejecución segura de los comandos de Nmap."""

import shutil
import subprocess

from src.scanning.targets import validate_target

# Niveles de escaneo (mismo valor que scan.type) y su etiqueta para la interfaz
LEVELS = {
    "ligero": "Nivel 1 · Centinela",
    "completo": "Nivel 2 · Barrido completo",
}

# Tiempo máximo por defecto de un escaneo (30 minutos)
DEFAULT_TIMEOUT = 1800


class NmapError(RuntimeError):
    """Error al ejecutar Nmap, con un mensaje legible para la interfaz."""


def _validate_ports(ports):
    # Devuelve los puertos ordenados y sin repetir, o lanza ValueError
    if not ports:
        raise ValueError("El Nivel 1 necesita al menos un puerto.")
    clean = set()
    for port in ports:
        # bool es un int en Python: se rechaza expresamente
        if isinstance(port, bool) or not isinstance(port, int):
            raise ValueError(f"Puerto no válido: {port!r}.")
        if not 1 <= port <= 65535:
            raise ValueError(f"Puerto fuera de rango (1-65535): {port}.")
        clean.add(port)
    return sorted(clean)


def build_nmap_command(target, level, xml_path, ports=None, all_ports=False):
    # Devuelve la lista de argumentos de Nmap; el objetivo va siempre el último
    # Defensa en profundidad: el objetivo se vuelve a validar aquí
    target = validate_target(target)

    cmd = ["nmap", "-sT", "-sV", "--script", "vulners", "-oX", str(xml_path)]

    if level == "completo":
        if all_ports:
            cmd.append("-p-")
    elif level == "ligero":
        # all_ports se ignora: el Nivel 1 solo escanea los puertos indicados
        cmd += ["-p", ",".join(str(port) for port in _validate_ports(ports))]
    else:
        raise ValueError(f"Nivel de escaneo desconocido: {level!r}.")

    cmd.append(target)
    return cmd


def _last_lines(text, count=5):
    # Últimas líneas no vacías de un texto, unidas en una sola cadena
    lines = [line.strip() for line in (text or "").splitlines() if line.strip()]
    return " · ".join(lines[-count:])


def run_nmap(cmd, timeout=DEFAULT_TIMEOUT):
    # Ejecuta el comando (lista de argumentos, nunca a través de la shell)
    if shutil.which(cmd[0]) is None:
        raise NmapError("Nmap no está instalado o no está en el PATH.")

    try:
        result = subprocess.run(
            cmd,
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError as error:
        raise NmapError("Nmap no está instalado o no está en el PATH.") from error
    except subprocess.TimeoutExpired as error:
        raise NmapError(
            f"Nmap ha superado el tiempo máximo ({round(timeout / 60)} min) y se ha detenido."
        ) from error

    if result.returncode != 0:
        detail = _last_lines(result.stderr) or "sin detalles en la salida de error"
        raise NmapError(f"Nmap ha terminado con error (código {result.returncode}): {detail}")

    return result
