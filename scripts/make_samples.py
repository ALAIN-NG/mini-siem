"""Génère des journaux d'exemple réalistes pour mini-siem.

Une journée de trafic normal (SSH et web) dans laquelle sont cachées
exactement trois attaques, une par règle fournie :

  - R-001 : brute force SSH depuis 203.0.113.7 à 10:52
  - R-002 : scan de contenu web depuis 198.51.100.23 à 11:15
  - R-003 : mot de passe trouvé depuis 203.0.113.50 à 14:20

Toutes les adresses viennent des plages réservées à la documentation (RFC 5737) :
192.0.2.0/24 (trafic légitime), 198.51.100.0/24 et 203.0.113.0/24 (attaquants).

Usage : python scripts/make_samples.py   (écrit samples/auth.log et samples/access.log)
"""

import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

SEED = 2026  # même graine = mêmes fichiers à chaque exécution (tests reproductibles)
TZ = timezone(timedelta(hours=1))
DAY = datetime(2026, 12, 14, tzinfo=TZ)
HOST = "srv-web01"
OUT = Path(__file__).resolve().parent.parent / "samples"

rng = random.Random(SEED)


def at(h: int, m: int = 0, s: float = 0) -> datetime:
    return DAY + timedelta(hours=h, minutes=m, seconds=s)


# --------------------------------------------------------------------------- SSH
def syslog(ts: datetime, proc: str, msg: str) -> tuple[datetime, str]:
    pid = rng.randint(1000, 60000)
    return ts, f"{ts:%b} {ts.day:2d} {ts:%H:%M:%S} {HOST} {proc}[{pid}]: {msg}"


def port() -> int:
    return rng.randint(40000, 65000)


def failed(user: str, ip: str, invalid: bool = False) -> str:
    who = f"invalid user {user}" if invalid else user
    return f"Failed password for {who} from {ip} port {port()} ssh2"


def accepted(method: str, user: str, ip: str) -> str:
    return f"Accepted {method} for {user} from {ip} port {port()} ssh2"


def ssh_lines() -> list[tuple[datetime, str]]:
    lines = []
    cron = "pam_unix(cron:session): session opened for user root(uid=0)"

    # Bruit de fond : tâches CRON toutes les 30 minutes (lignes non SSH, ignorées)
    for k in range(48):
        lines.append(syslog(DAY + timedelta(minutes=30 * k, seconds=1), "CRON", cron))

    # Trafic normal : l'administrateur se connecte plusieurs fois dans la journée,
    # parfois après UNE faute de frappe (ne doit déclencher aucune règle).
    for h in (8, 9, 11, 13, 15, 16, 17):
        ts = at(h, rng.randint(0, 50), rng.randint(0, 59))
        if rng.random() < 0.4:
            lines.append(syslog(ts, "sshd", failed("alain", "192.0.2.10")))
            ts += timedelta(seconds=rng.randint(4, 9))
        lines.append(syslog(ts, "sshd", accepted("publickey", "alain", "192.0.2.10")))

    # Attaque 1 (R-001) : brute force, 8 tentatives en ~20 s, sans succès.
    # Pour un utilisateur inexistant, sshd écrit DEUX lignes par tentative.
    ts = at(10, 52, 0)
    for user in ["root", "admin", "test", "oracle", "ubuntu", "root", "pi", "guest"]:
        if user == "root":
            lines.append(syslog(ts, "sshd", failed("root", "203.0.113.7")))
        else:
            lines.append(syslog(ts, "sshd", f"Invalid user {user} from 203.0.113.7 port {port()}"))
            one_sec_later = ts + timedelta(seconds=1)
            lines.append(syslog(one_sec_later, "sshd", failed(user, "203.0.113.7", invalid=True)))
        ts += timedelta(seconds=rng.uniform(2, 3))

    # Attaque 2 (R-003) : 4 échecs lents (sous le seuil de R-001), puis le bon mot de passe.
    ts = at(14, 20, 0)
    for _ in range(4):
        lines.append(syslog(ts, "sshd", failed("deploy", "203.0.113.50")))
        ts += timedelta(seconds=rng.randint(15, 25))
    ts += timedelta(seconds=30)
    lines.append(syslog(ts, "sshd", accepted("password", "deploy", "203.0.113.50")))
    return lines


# --------------------------------------------------------------------------- Web
BROWSER = "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0"
PAGES = [
    "/",
    "/about",
    "/contact",
    "/blog",
    "/blog/1",
    "/blog/2",
    "/static/style.css",
    "/static/app.js",
    "/images/logo.png",
]
WORDLIST = [
    "/admin",
    "/administrator",
    "/wp-login.php",
    "/wp-admin/",
    "/.env",
    "/.git/config",
    "/phpmyadmin/",
    "/backup.zip",
    "/backup.sql",
    "/config.php",
    "/server-status",
    "/.htaccess",
    "/login",
    "/console",
    "/api/v1/users",
    "/actuator/health",
    "/vendor/phpunit/",
    "/cgi-bin/test.cgi",
    "/xmlrpc.php",
    "/debug",
    "/old/",
    "/test.php",
    "/info.php",
    "/db/",
    "/shell.php",
    "/.DS_Store",
    "/web.config",
    "/install.php",
    "/setup/",
    "/dump.sql",
]


def combined(ts: datetime, ip: str, req: str, status: int, ua: str) -> tuple[datetime, str]:
    size = rng.randint(150, 9000) if status == 200 else rng.randint(150, 600)
    return ts, f'{ip} - - [{ts:%d/%b/%Y:%H:%M:%S %z}] "{req}" {status} {size} "-" "{ua}"'


def web_lines() -> list[tuple[datetime, str]]:
    lines = []

    # Trafic normal : 400 visites de pages sur la journée, quelques 404 isolés
    for _ in range(400):
        ts = at(7) + timedelta(seconds=rng.randint(0, 13 * 3600))
        ip = f"192.0.2.{rng.randint(20, 60)}"
        if rng.random() < 0.03:
            lines.append(combined(ts, ip, "GET /favicon.ico HTTP/1.1", 404, BROWSER))
        else:
            lines.append(combined(ts, ip, f"GET {rng.choice(PAGES)} HTTP/1.1", 200, BROWSER))

    # Un lien cassé rechargé 12 fois : beaucoup de 404, mais toujours le MÊME chemin
    # → ne doit PAS déclencher R-002 (qui compte les chemins distincts).
    ts = at(9, 30)
    for _ in range(12):
        lines.append(combined(ts, "192.0.2.99", "GET /old-page HTTP/1.1", 404, BROWSER))
        ts += timedelta(seconds=rng.uniform(1, 4))

    # Attaque 3 (R-002) : scan de 30 chemins différents en ~25 s, outil automatique
    ts = at(11, 15, 0)
    lines.append(combined(ts, "198.51.100.23", "\\x16\\x03\\x01\\x00\\xa5", 400, "-"))
    for path in WORDLIST:
        ts += timedelta(seconds=rng.uniform(0.5, 1.0))
        lines.append(
            combined(ts, "198.51.100.23", f"GET {path} HTTP/1.1", 404, "Mozilla/5.0 zgrab/0.x")
        )
    return lines


def write(name: str, lines: list[tuple[datetime, str]]) -> None:
    lines.sort(key=lambda x: x[0])  # un journal est toujours chronologique
    OUT.mkdir(exist_ok=True)
    (OUT / name).write_text("".join(line + "\n" for _, line in lines), encoding="utf-8")
    print(f"{OUT / name} : {len(lines)} lignes")


if __name__ == "__main__":
    write("auth.log", ssh_lines())
    write("access.log", web_lines())
