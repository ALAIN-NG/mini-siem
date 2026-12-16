"""T-14 : les journaux d'exemple contiennent exactement une attaque de chaque type."""

import json
from pathlib import Path

from minisiem.cli import main

ROOT = Path(__file__).resolve().parent.parent
LOGS = [str(ROOT / "samples" / "auth.log"), str(ROOT / "samples" / "access.log")]
RULES = ["-r", str(ROOT / "rules")]


def run_json(tmp_path, *extra):
    out = tmp_path / "alerts.json"
    code = main(["--year", "2026", *RULES, "-o", "json", "-f", str(out), *extra, *LOGS])
    return code, json.loads(out.read_text(encoding="utf-8"))


# T-14 : exactement 3 alertes, les bonnes règles sur les bonnes IP, aucun faux positif
def test_samples_exactly_three_alerts(tmp_path):
    code, doc = run_json(tmp_path)
    assert code == 1  # au moins une alerte
    found = {(a["rule_id"], a["group"]["src_ip"]) for a in doc["alerts"]}
    assert found == {
        ("R-001", "203.0.113.7"),  # brute force
        ("R-002", "198.51.100.23"),  # scan web
        ("R-003", "203.0.113.50"),  # mot de passe trouvé
    }
    # Pièges évités : l'admin qui se trompe une fois (192.0.2.10) et le lien cassé
    # rechargé 12 fois (192.0.2.99) ne déclenchent rien.
    assert doc["summary"]["alerts"] == 3
    assert doc["alerts"][0]["severity"] == "critical"  # le plus grave en premier


def test_min_severity_filter(tmp_path):
    _, doc = run_json(tmp_path, "--min-severity", "high")
    assert sorted(a["rule_id"] for a in doc["alerts"]) == ["R-001", "R-003"]
