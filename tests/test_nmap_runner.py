import pytest

from src.scanning.nmap_runner import build_nmap_command

XML = "/tmp/orca/scan.xml"


def test_completo_command_exact():
    # Nivel 2 con los 1.000 puertos por defecto: comando exacto, objetivo al final
    assert build_nmap_command("scanme.nmap.org", "completo", XML) == [
        "nmap", "-sT", "-sV", "--script", "vulners", "-oX", XML, "scanme.nmap.org",
    ]


def test_completo_all_ports_adds_p_dash():
    # Nivel 2 con todos los puertos añade "-p-" antes del objetivo
    cmd = build_nmap_command("10.0.0.0/24", "completo", XML, all_ports=True)

    assert "-p-" in cmd
    assert cmd[-1] == "10.0.0.0/24"


def test_ligero_ports_sorted_without_duplicates():
    # Nivel 1: "-p" con los puertos ordenados y sin repetir
    cmd = build_nmap_command("scanme.nmap.org", "ligero", XML, ports=[80, 22, 80])

    index = cmd.index("-p")
    assert cmd[index + 1] == "22,80"
    assert cmd[-1] == "scanme.nmap.org"


def test_ligero_without_ports_raises():
    # Nivel 1 sin puertos (None o lista vacía) -> ValueError
    with pytest.raises(ValueError):
        build_nmap_command("scanme.nmap.org", "ligero", XML)
    with pytest.raises(ValueError):
        build_nmap_command("scanme.nmap.org", "ligero", XML, ports=[])


@pytest.mark.parametrize("port", [0, 70000])
def test_ligero_port_out_of_range_raises(port):
    # Puertos fuera de 1-65535 -> ValueError
    with pytest.raises(ValueError):
        build_nmap_command("scanme.nmap.org", "ligero", XML, ports=[22, port])


def test_nmap_option_as_target_raises():
    # Un objetivo que es una opción de Nmap se rechaza aunque llegue hasta aquí
    with pytest.raises(ValueError):
        build_nmap_command("-oN /tmp/x", "completo", XML)


def test_unknown_level_raises():
    # Solo existen los niveles "ligero" y "completo"
    with pytest.raises(ValueError):
        build_nmap_command("scanme.nmap.org", "agresivo", XML)
