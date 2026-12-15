from datetime import datetime, timedelta, timezone
from pathlib import Path

from minisiem.engine import Engine
from minisiem.event import Event
from minisiem.rules import load_rule

RULES = Path(__file__).parent.parent / "rules"
T0 = datetime(2026, 12, 14, 10, 0, 0, tzinfo=timezone(timedelta(hours=1)))
IP = "203.0.113.7"


def ssh(sec, action="auth_failure", ip=IP):
    return Event(
        timestamp=T0 + timedelta(seconds=sec),
        source="ssh",
        host="h",
        action=action,
        src_ip=ip,
        user="root",
        raw=f"ssh {action} t+{sec}",
    )


def web(sec, path, status=404, ip="198.51.100.23"):
    return Event(
        timestamp=T0 + timedelta(seconds=sec),
        source="web",
        host="",
        action="http_request",
        src_ip=ip,
        status=status,
        path=path,
        raw=f"GET {path}",
    )


def alerts(rule_file, events):
    return list(Engine([load_rule(RULES / rule_file)]).run(events))


# T-09 : 4 échecs en 60 s, puis un 5e deux minutes plus tard → la fenêtre a glissé, pas d'alerte
def test_threshold_window_slides():
    events = [ssh(0), ssh(10), ssh(20), ssh(30), ssh(150)]
    assert alerts("r001_ssh_bruteforce.yml", events) == []


# T-10 : 12 échecs en 30 s → UNE seule alerte (anti-doublons)
def test_threshold_single_alert_per_burst():
    events = [ssh(i * 2.5) for i in range(12)]
    result = alerts("r001_ssh_bruteforce.yml", events)
    assert len(result) == 1
    a = result[0]
    assert a.rule_id == "R-001" and a.group == {"src_ip": IP} and a.count == 5
    assert len(a.samples) == 3


# Deux IP différentes → compteurs séparés
def test_threshold_groups_are_separate():
    events = [ssh(i, ip="203.0.113.1" if i % 2 else "203.0.113.2") for i in range(8)]
    assert alerts("r001_ssh_bruteforce.yml", events) == []  # 4 échecs chacune


# T-11 : 25 fois le même chemin → rien ; puis des chemins différents → une alerte
def test_distinct_paths():
    same = [web(i, "/admin") for i in range(25)]
    assert alerts("r002_web_scan.yml", same) == []

    different = same + [web(30 + i, f"/page{i}") for i in range(20)]
    result = alerts("r002_web_scan.yml", different)
    assert len(result) == 1 and result[0].count == 20


# T-12 : 3 échecs puis réussite à 2 min → alerte ; même chose à 10 min → rien
def test_sequence_success_after_failures():
    fast = [ssh(0), ssh(5), ssh(10), ssh(120, action="auth_success")]
    result = alerts("r003_ssh_success_after_failures.yml", fast)
    assert len(result) == 1 and result[0].severity == "critical" and result[0].count == 4

    slow = [ssh(0), ssh(5), ssh(10), ssh(600, action="auth_success")]
    assert alerts("r003_ssh_success_after_failures.yml", slow) == []


# Une réussite sans échecs avant → rien (connexion normale)
def test_sequence_normal_login():
    assert alerts("r003_ssh_success_after_failures.yml", [ssh(0, action="auth_success")]) == []
