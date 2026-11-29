"""Fase del ataque (MITRE ATT&CK) según el tipo de exploit público de Exploit-DB.

Clasificación orientativa y fija: no se guarda en la BD ni cambia la puntuación del
ranking; se calcula al vuelo para la interfaz. Las URLs salen SOLO de este mapa, nunca de
datos externos.
"""

from types import MappingProxyType

_ATTACK = "https://attack.mitre.org"


def _phase(key, name, tactic_id, tactic_name, technique_id, technique_name, warning=None):
    # Entrada del mapa (de solo lectura, para que nadie la modifique por error)
    return MappingProxyType({
        "key": key,
        "name": name,
        "tactic_id": tactic_id,
        "tactic_name": tactic_name,
        "tactic_url": f"{_ATTACK}/tactics/{tactic_id}/",
        "technique_id": technique_id,
        "technique_name": technique_name,
        "technique_url": f"{_ATTACK}/techniques/{technique_id}/",
        "warning": warning,
    })


INITIAL_ACCESS = _phase("initial-access", "Acceso inicial", "TA0001", "Initial Access",
                        "T1190", "Exploit Public-Facing Application")
PRIVILEGE_ESCALATION = _phase("privilege-escalation", "Escalada de privilegios", "TA0004",
                              "Privilege Escalation", "T1068",
                              "Exploitation for Privilege Escalation")
IMPACT = _phase("impact", "Impacto", "TA0040", "Impact", "T1499", "Endpoint Denial of Service",
                warning="no probar sin permiso")

# Tipo de exploit de Exploit-DB (en minúsculas) -> fase
EXPLOIT_TYPE_PHASES = MappingProxyType({
    "remote": INITIAL_ACCESS,
    "webapps": INITIAL_ACCESS,
    "local": PRIVILEGE_ESCALATION,
    "dos": IMPACT,
})

# Orden fijo en que se muestran las fases
PHASE_ORDER = (INITIAL_ACCESS, PRIVILEGE_ESCALATION, IMPACT)


def phases_for_types(exploit_types):
    # Fases sin repetir y en orden fijo para unos tipos de exploit; los tipos
    # desconocidos o vacíos se ignoran. Sin tipos -> lista vacía (no se inventa una fase).
    found = {
        EXPLOIT_TYPE_PHASES[key]["key"]
        for key in ((t or "").strip().lower() for t in exploit_types)
        if key in EXPLOIT_TYPE_PHASES
    }
    return [phase for phase in PHASE_ORDER if phase["key"] in found]


def attack_phases(exploits):
    # Fases de una CVE a partir de sus exploits (filas de get_exploits)
    return phases_for_types(exploit["type"] for exploit in exploits)
