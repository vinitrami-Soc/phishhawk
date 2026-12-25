"""The ATT&CK names and tactics PhishHawk reports, against release 20 of the matrix."""

import re
from pathlib import Path

from phishhawk import attack

SOURCES = Path(attack.__file__).parent


def test_every_technique_a_signal_carries_is_named_explained_and_placed():
    used = {t for path in SOURCES.rglob("*.py") if path.name != "attack.py"
            for t in re.findall(r'"(T\d{4}(?:\.\d{3})?)"', path.read_text("utf-8"))}
    assert used and used <= set(attack.TECHNIQUES)
    assert set(attack.EVIDENCE) == set(attack.TECHNIQUES)
    for technique in attack.TECHNIQUES:
        assert attack.technique_tactic(technique) in attack.TACTIC_ORDER, technique


def test_impersonation_is_the_technique_attack_19_moved_it_to():
    # T1656 was revoked in favour of T1684.001 on 14 April 2026.
    assert "T1656" not in attack.TECHNIQUES
    assert attack.technique_name("T1684.001") == "Social Engineering: Impersonation"
    assert attack.technique_url("T1684.001") == "https://attack.mitre.org/techniques/T1684/001/"


def test_defense_evasion_is_now_stealth_and_defense_impairment():
    assert len(attack.ENTERPRISE_TACTICS) == 15 and "Defense Evasion" not in attack.ENTERPRISE_TACTICS
    assert attack.technique_tactic("T1036.007") == "Stealth"
    assert attack.technique_tactic("T1553.005") == "Defense Impairment"
    order = [attack.ENTERPRISE_TACTICS.index(t) for t in attack.TACTIC_ORDER]
    assert order == sorted(order)  # both lists follow the matrix
