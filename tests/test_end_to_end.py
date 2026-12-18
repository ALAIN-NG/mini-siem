"""T-14 / T-30 : les journaux d'exemple déclenchent exactement les alertes attendues."""

import json
from pathlib import Path

from minisiem.cli import main

ROOT = Path(__file__).resolve().parent.parent
LOGS = [str(ROOT / "samples" / "auth.log"), str(ROOT / "samples" / "access.log")]

EXPECTED = {
    ("R-001", "203.0.113.7"),  # bruteforce : 8 essais en 20 s…
    ("R-007", "203.0.113.7"),  # …sur 7 comptes différents (recouvrement assumé)
    ("R-002", "198.51.100.23"),  # scan : 30 chemins…
    ("R-006", "198.51.100.23"),  # …dont /.env et des sauvegardes .sql (recouvrement)
    ("R-003", "203.0.113.50"),  # success : mot de passe trouvé
    ("R-004", "198.51.100.77"),  # weblogin : formulaire WordPress
    ("R-005", "203.0.113.99"),  # root : connexion root nocturne
    ("R-006", "198.51.100.150"),  # sensitive : une seule requête vers /.git/config
    ("R-007", "203.0.113.80"),  # spray : 6 comptes, un essai chacun
    ("R-008", "admin"),  # distributed : 6 IP sur le compte admin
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
    # Pièges évités : la faute de frappe et la connexion root de l'administrateur
    # (192.0.2.10, liste blanche) et le lien cassé rechargé 12 fois (192.0.2.99).
    assert doc["summary"]["alerts"] == len(EXPECTED)
    assert doc["alerts"][0]["severity"] == "critical"  # le plus grave en premier


def test_min_severity_filter(tmp_path):
    _, doc = run_json(tmp_path, "--min-severity", "high")
    assert sorted(a["rule_id"] for a in doc["alerts"]) == [
        "R-001",
        "R-003",
        "R-004",
        "R-005",
        "R-007",
        "R-007",
        "R-008",
    ]
