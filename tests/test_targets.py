import pytest

from src.scanning.targets import validate_target


@pytest.mark.parametrize("target", [
    "45.33.32.156",
    "2600:3c01::f03c:91ff:fe18:bb2f",
    "10.0.0.0/24",
    "scanme.nmap.org",
])
def test_validate_target_accepts_valid_targets(target):
    # IPv4, IPv6, red CIDR y nombre de host se aceptan tal cual
    assert validate_target(target) == target


def test_validate_target_strips_surrounding_spaces():
    # Los espacios alrededor se quitan
    assert validate_target("  scanme.nmap.org  ") == "scanme.nmap.org"


@pytest.mark.parametrize("target", [
    "",
    "scanme.nmap.org; rm -rf /",
    "-oN /tmp/x",
    "--script=evil",
    "host name",
    "a" * 300,
    "bad_host!",
])
def test_validate_target_rejects_invalid_targets(target):
    # Vacío, espacios internos, opciones de Nmap, demasiado largo o caracteres no permitidos
    with pytest.raises(ValueError):
        validate_target(target)
