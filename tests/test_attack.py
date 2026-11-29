"""Fase del ataque (MITRE ATT&CK) según el tipo de exploit."""

from src.analysis.attack import (
    IMPACT,
    INITIAL_ACCESS,
    PRIVILEGE_ESCALATION,
    attack_phases,
    phases_for_types,
)


def _exploits(*types):
    return [{"edb_id": i, "title": "x", "type": t, "verified": 0} for i, t in enumerate(types)]


def _keys(phases):
    return [phase["key"] for phase in phases]


def test_each_type_maps_to_its_phase():
    assert attack_phases(_exploits("remote")) == [INITIAL_ACCESS]
    assert attack_phases(_exploits("webapps")) == [INITIAL_ACCESS]
    assert attack_phases(_exploits("local")) == [PRIVILEGE_ESCALATION]
    assert attack_phases(_exploits("dos")) == [IMPACT]


def test_phase_data_and_official_urls():
    assert INITIAL_ACCESS["name"] == "Acceso inicial"
    assert INITIAL_ACCESS["tactic_id"] == "TA0001"
    assert INITIAL_ACCESS["technique_id"] == "T1190"
    assert INITIAL_ACCESS["tactic_url"] == "https://attack.mitre.org/tactics/TA0001/"
    assert INITIAL_ACCESS["technique_url"] == "https://attack.mitre.org/techniques/T1190/"
    assert INITIAL_ACCESS["warning"] is None

    assert PRIVILEGE_ESCALATION["name"] == "Escalada de privilegios"
    assert PRIVILEGE_ESCALATION["tactic_url"] == "https://attack.mitre.org/tactics/TA0004/"
    assert PRIVILEGE_ESCALATION["technique_url"] == "https://attack.mitre.org/techniques/T1068/"

    assert IMPACT["name"] == "Impacto"
    assert IMPACT["tactic_url"] == "https://attack.mitre.org/tactics/TA0040/"
    assert IMPACT["technique_url"] == "https://attack.mitre.org/techniques/T1499/"
    assert IMPACT["warning"] == "no probar sin permiso"


def test_remote_and_webapps_give_a_single_initial_access():
    assert attack_phases(_exploits("remote", "webapps", "remote")) == [INITIAL_ACCESS]


def test_several_types_give_phases_in_fixed_order():
    phases = attack_phases(_exploits("dos", "local", "webapps"))

    assert _keys(phases) == ["initial-access", "privilege-escalation", "impact"]


def test_type_is_case_insensitive():
    assert attack_phases(_exploits(" Remote ", "LOCAL")) == [INITIAL_ACCESS, PRIVILEGE_ESCALATION]


def test_unknown_or_empty_types_are_ignored():
    assert attack_phases(_exploits("hardware", "", None, "shellcode")) == []
    assert attack_phases(_exploits("papers", "dos")) == [IMPACT]


def test_no_exploits_gives_no_phase():
    assert attack_phases([]) == []
    assert phases_for_types([]) == []


def test_urls_never_come_from_the_data():
    # Aunque el tipo traiga algo parecido a una URL, solo se usan las del mapa fijo
    assert attack_phases(_exploits("https://evil.example/remote")) == []
