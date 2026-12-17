"""T-14 / T-30 : les journaux d'exemple déclenchent exactement les alertes attendues."""

import json
from pathlib import Path

from minisiem.cli import main

ROOT = Path(__file__).resolve().parent.parent
LOGS = [str(ROOT / "samples" / "auth.log"), str(ROOT / "samples" / "access.log")]

EXPECTED = {
    ("R-001", "203.0.113.7"),  # brute force SSH…
    ("R-007", "203.0.113.7"),  # …qui essaie aussi 7 comptes différents (spraying)
    ("R-002", "198.51.100.23"),  # scan web…
    ("R-006", "198.51.100.23"),  # …qui demande aussi /.env et des sauvegardes .sql
    ("R-003", "203.0.113.50"),  # mot de passe trouvé
}


def run_json(tmp_path, *extra):
    out = tmp_path / "alerts.json"
    code = main(["--year", "2026", "-o", "json", "-f", str(out), *extra, *LOGS])
    return code, json.loads(out.read_text(encoding="utf-8"))


def found(doc):
    # (règle, valeur du groupe) : src_ip pour la plupart, user pour R-008
    return {(a["rule_id"], next(iter(a["group"].values()))) for a in doc["alerts"]}


def test_samples_expected_alerts(tmp_path):
    code, doc = run_json(tmp_path)
    assert code == 1  # au moins une alerte
    assert found(doc) == EXPECTED
    # Pièges évités : l'admin qui se trompe une fois (192.0.2.10) et le lien cassé
    # rechargé 12 fois (192.0.2.99) ne déclenchent rien.
    assert doc["summary"]["alerts"] == len(EXPECTED)
    assert doc["alerts"][0]["severity"] == "critical"  # le plus grave en premier


def test_min_severity_filter(tmp_path):
    _, doc = run_json(tmp_path, "--min-severity", "high")
    assert sorted(a["rule_id"] for a in doc["alerts"]) == ["R-001", "R-003", "R-007"]
