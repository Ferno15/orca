"""Validación de los objetivos de escaneo que introduce el usuario."""

import ipaddress
import re

# Caracteres permitidos en un nombre de host (solo ASCII)
_HOSTNAME_CHARS = re.compile(r"^[A-Za-z0-9.-]+$")
# Etiqueta de un nombre de host: 1-63 caracteres, sin guion al principio ni al final
_HOSTNAME_LABEL = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
# Valor que solo tiene dígitos y puntos (parece una IPv4)
_LOOKS_LIKE_IPV4 = re.compile(r"^[0-9.]+$")


def _is_ip_or_network(value):
    # True si value es una IPv4, una IPv6 o una red en notación CIDR
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        pass
    if "/" in value:
        try:
            # strict=False admite redes con bits de host (10.0.0.5/24), como Nmap
            ipaddress.ip_network(value, strict=False)
            return True
        except ValueError:
            pass
    return False


def _is_hostname(value):
    # True si value es un nombre de host válido
    if len(value) > 253 or not _HOSTNAME_CHARS.match(value):
        return False
    # Algo como 10.0.0.256 no es una IP válida y tampoco se acepta como nombre
    if _LOOKS_LIKE_IPV4.match(value):
        return False
    labels = value.split(".")
    return all(_HOSTNAME_LABEL.match(label) for label in labels)


def validate_target(target):
    # Devuelve el objetivo sin espacios alrededor o lanza ValueError con el motivo
    if target is None:
        raise ValueError("El objetivo no puede estar vacío.")

    value = target.strip()
    if not value:
        raise ValueError("El objetivo no puede estar vacío.")
    # Nunca se debe poder colar una opción de Nmap
    if value.startswith("-"):
        raise ValueError("El objetivo no puede empezar por «-».")
    if any(char.isspace() for char in value):
        raise ValueError("El objetivo no puede contener espacios.")

    if _is_ip_or_network(value) or _is_hostname(value):
        return value

    raise ValueError(
        "Objetivo no válido: indica una IP, una red en notación CIDR "
        "(p. ej. 10.0.0.0/24) o un nombre de host (letras, números, guiones y puntos)."
    )
