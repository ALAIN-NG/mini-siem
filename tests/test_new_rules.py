"""T-20 à T-24 : chaque nouvelle règle se déclenche sur son scénario, et pas juste en dessous."""

from datetime import datetime, timedelta, timezone

from minisiem.cli import DEFAULT_RULES
from minisiem.engine import Engine
from minisiem.event import Event
from minisiem.rules import load_rule

T0 = datetime(2026, 12, 14, 10, 0, tzinfo=timezone(timedelta(hours=1)))


def ssh(sec, user="root", ip="203.0.113.7", action="auth_failure"):
    return Event(
        timestamp=T0 + timedelta(seconds=sec),
        source="ssh",
        host="h",
        action=action,
        src_ip=ip,
        user=user,
        raw=f"ssh {action} {user} {ip}",
    )


def web(sec, path, status=404, method="GET", ip="198.51.100.23"):
    return Event(
        timestamp=T0 + timedelta(seconds=sec),
        source="web",
        host="",
        action="http_request",
        src_ip=ip,
        status=status,
        method=method,
        path=path,
        raw=f"{method} {path} {status}",
    )


def alerts(rule_file, events):
    return list(Engine([load_rule(DEFAULT_RULES / rule_file)]).run(events))


# T-20 : R-004, brute force sur un formulaire web
def test_r004_web_login_bruteforce():
    rule = "r004_web_login_bruteforce.yml"
    attempts = [web(i * 3, "/wp-login.php", status=403, method="POST") for i in range(10)]
    assert len(alerts(rule, attempts)) == 1
    assert alerts(rule, attempts[:9]) == []  # juste sous le seuil
    gets = [web(i, "/wp-login.php", status=403, method="GET") for i in range(10)]
    assert alerts(rule, gets) == []  # pas des tentatives de connexion
    ok = [web(i, "/login", status=200, method="POST") for i in range(10)]
    assert alerts(rule, ok) == []  # connexions réussies


# T-21 : R-005, connexion root réussie, sauf depuis un poste d'administration
def test_r005_root_login():
    rule = "r005_ssh_root_login.yml"
    assert len(alerts(rule, [ssh(0, action="auth_success")])) == 1
    assert alerts(rule, [ssh(0, action="auth_success", ip="192.0.2.10")]) == []  # liste blanche
    assert alerts(rule, [ssh(0, user="alain", action="auth_success")]) == []  # pas root
    assert alerts(rule, [ssh(0)]) == []  # échec


# T-22 : R-006, fichiers sensibles (une seule requête suffit)
def test_r006_sensitive_files():
    rule = "r006_sensitive_files.yml"
    for path in ["/.env", "/.git/config", "/app/.ENV", "/backup.sql", "/wp-config.php"]:
        assert len(alerts(rule, [web(0, path)])) == 1, path
    for path in ["/", "/environment", "/blog/git-tutorial", "/sql-cours.html"]:
        assert alerts(rule, [web(0, path)]) == [], path


# T-23 : R-007, password spraying (comptes distincts depuis une IP)
def test_r007_password_spraying():
    rule = "r007_ssh_password_spraying.yml"
    users = ["root", "admin", "oracle", "deploy", "backup"]
    assert len(alerts(rule, [ssh(i * 30, user=u) for i, u in enumerate(users)])) == 1
    assert alerts(rule, [ssh(i * 30, user=u) for i, u in enumerate(users[:4])]) == []
    same_user = [ssh(i * 5, user="root") for i in range(20)]  # brute force classique
    assert alerts(rule, same_user) == []


# T-24 : R-008, brute force distribué (IP distinctes sur un compte)
def test_r008_distributed_bruteforce():
    rule = "r008_ssh_distributed_bruteforce.yml"
    botnet = [ssh(i * 60, user="deploy", ip=f"203.0.113.{100 + i}") for i in range(5)]
    result = alerts(rule, botnet)
    assert len(result) == 1 and result[0].group == {"user": "deploy"}
    assert alerts(rule, botnet[:4]) == []
    slow = [ssh(i * 200, user="deploy", ip=f"203.0.113.{100 + i}") for i in range(5)]
    assert alerts(rule, slow) == []  # étalé sur plus de 10 min
