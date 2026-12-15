from pathlib import Path

import pytest

from minisiem.rules import RuleError, load_rule, load_rules

RULES_DIR = Path(__file__).parent.parent / "rules"

VALID = """\
id: R-900
title: Test
severity: high
type: threshold
match: { source: ssh, action: auth_failure }
group_by: src_ip
threshold: 5
window: 60s
"""


def write(tmp_path, text):
    p = tmp_path / "rule.yml"
    p.write_text(text)
    return p


def test_provided_rules_load():
    rules = load_rules(RULES_DIR)
    assert [r.id for r in rules] == ["R-001", "R-002", "R-003"]


# T-08 : erreurs claires, avec le fichier et le champ en cause
@pytest.mark.parametrize(
    "change, expected",
    [
        (("threshold: 5\n", ""), "champ obligatoire manquant : threshold"),
        (("severity: high", "severity: urgent"), "severity invalide"),
        (("window: 60s", "window: 10x"), "durée invalide"),
        (("threshold: 5", "threshold: 0"), "entier positif"),
        (("group_by: src_ip", "group_by: adresse"), "champ inconnu"),
        (("type: threshold", "type: magic"), "type invalide"),
    ],
)
def test_invalid_rules(tmp_path, change, expected):
    p = write(tmp_path, VALID.replace(*change))
    with pytest.raises(RuleError, match=expected) as err:
        load_rule(p)
    assert "rule.yml" in str(err.value)  # le fichier est nommé


def test_unsafe_yaml_is_refused(tmp_path):
    # Avec yaml.load, ceci exécuterait une commande. safe_load le refuse.
    p = write(tmp_path, '!!python/object/apply:os.system ["echo pirate"]\n')
    with pytest.raises(RuleError):
        load_rule(p)
