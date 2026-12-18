"""Génère des journaux d'exemple réalistes pour mini-siem.

Une journée de trafic normal (SSH et web) dans laquelle sont cachées des attaques,
une par règle fournie. Chaque attaque a sa propre adresse source :

  bruteforce   10:52  203.0.113.7      R-001 (+ R-007 : 7 comptes différents)
  success      14:20  203.0.113.50     R-003
  scan         11:15  198.51.100.23    R-002 (+ R-006 : /.env, *.sql…)
  weblogin     12:05  198.51.100.77    R-004
  root         03:12  203.0.113.99     R-005
  sensitive    16:40  198.51.100.150   R-006
  spray        13:00  203.0.113.80     R-007
  distributed  15:30  203.0.113.200-205 R-008 (compte « admin »)

Le trafic normal contient des pièges qui ne doivent RIEN déclencher : une faute de frappe
de l'administrateur, une connexion root depuis le poste d'administration (liste blanche),
un lien cassé rechargé 12 fois.

Toutes les adresses viennent des plages réservées à la documentation (RFC 5737).

Exemples :
  python scripts/make_samples.py                         # toutes les attaques → samples/
  python scripts/make_samples.py --attacks scan,root -o /tmp/demo
  python scripts/make_samples.py --noise 200 -o /tmp/gros   # journée très chargée
"""

import argparse
import random
from collections.abc import Callable
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

TZ = timezone(timedelta(hours=1))
HOST = "srv-web01"
Line = tuple[datetime, str]


class Day:
    """Une journée simulée : horloge, hasard reproductible, lignes SSH et web."""

    def __init__(self, day: date, seed: int) -> None:
        self.start = datetime(day.year, day.month, day.day, tzinfo=TZ)
        self.rng = random.Random(seed)  # même graine = mêmes fichiers
        self.ssh: list[Line] = []
        self.web: list[Line] = []

    def at(self, h: int, m: int = 0, s: float = 0) -> datetime:
        return self.start + timedelta(hours=h, minutes=m, seconds=s)

    def port(self) -> int:
        return self.rng.randint(40000, 65000)

    # --- SSH -------------------------------------------------------------------------
    def syslog(self, ts: datetime, proc: str, msg: str) -> None:
        pid = self.rng.randint(1000, 60000)
        self.ssh.append((ts, f"{ts:%b} {ts.day:2d} {ts:%H:%M:%S} {HOST} {proc}[{pid}]: {msg}"))

    def failed(self, ts: datetime, user: str, ip: str, invalid: bool = False) -> None:
        """Un échec ; pour un compte inexistant, sshd écrit DEUX lignes."""
        p = self.port()
        if invalid:
            self.syslog(ts, "sshd", f"Invalid user {user} from {ip} port {p}")
            ts += timedelta(seconds=1)
        who = f"invalid user {user}" if invalid else user
        self.syslog(ts, "sshd", f"Failed password for {who} from {ip} port {p} ssh2")

    def accepted(self, ts: datetime, method: str, user: str, ip: str) -> None:
        self.syslog(ts, "sshd", f"Accepted {method} for {user} from {ip} port {self.port()} ssh2")

    # --- Web -------------------------------------------------------------------------
    def request(self, ts: datetime, ip: str, req: str, status: int, ua: str) -> None:
        size = self.rng.randint(150, 9000) if status == 200 else self.rng.randint(150, 600)
        line = f'{ip} - - [{ts:%d/%b/%Y:%H:%M:%S %z}] "{req}" {status} {size} "-" "{ua}"'
        self.web.append((ts, line))


BROWSER = "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0"
PAGES = ["/", "/about", "/contact", "/blog", "/blog/1", "/blog/2", "/static/style.css"]
PAGES += ["/static/app.js", "/images/logo.png"]
WORDLIST = ["/admin", "/administrator", "/wp-login.php", "/wp-admin/", "/.env", "/.git/config"]
WORDLIST += ["/phpmyadmin/", "/backup.zip", "/backup.sql", "/config.php", "/server-status"]
WORDLIST += ["/.htaccess", "/login", "/console", "/api/v1/users", "/actuator/health"]
WORDLIST += ["/vendor/phpunit/", "/cgi-bin/test.cgi", "/xmlrpc.php", "/debug", "/old/"]
WORDLIST += ["/test.php", "/info.php", "/db/", "/shell.php", "/.DS_Store", "/web.config"]
WORDLIST += ["/install.php", "/setup/", "/dump.sql"]


# =============================================================================== Normal
def normal_traffic(d: Day, noise: float) -> None:
    cron = "pam_unix(cron:session): session opened for user root(uid=0)"
    for k in range(48):  # tâches CRON toutes les 30 min (lignes non SSH, ignorées)
        d.syslog(d.at(0, 30 * k, 1), "CRON", cron)

    # L'administrateur se connecte dans la journée, parfois après UNE faute de frappe
    for h in (8, 9, 11, 13, 15, 16, 17):
        ts = d.at(h, d.rng.randint(0, 50), d.rng.randint(0, 59))
        if d.rng.random() < 0.4:
            d.failed(ts, "alain", "192.0.2.10")
            ts += timedelta(seconds=d.rng.randint(4, 9))
        d.accepted(ts, "publickey", "alain", "192.0.2.10")

    # Piège R-005 : connexion root depuis le poste d'administration (liste blanche)
    d.accepted(d.at(9, 2, 30), "publickey", "root", "192.0.2.10")

    for _ in range(int(400 * noise)):  # visites de pages, quelques 404 isolés
        ts = d.at(7) + timedelta(seconds=d.rng.randint(0, 13 * 3600))
        ip = f"192.0.2.{d.rng.randint(20, 60)}"
        if d.rng.random() < 0.03:
            d.request(ts, ip, "GET /favicon.ico HTTP/1.1", 404, BROWSER)
        else:
            d.request(ts, ip, f"GET {d.rng.choice(PAGES)} HTTP/1.1", 200, BROWSER)

    # Piège R-002 : lien cassé rechargé 12 fois (beaucoup de 404, toujours le même chemin)
    ts = d.at(9, 30)
    for _ in range(12):
        d.request(ts, "192.0.2.99", "GET /old-page HTTP/1.1", 404, BROWSER)
        ts += timedelta(seconds=d.rng.uniform(1, 4))


# ============================================================================== Attaques
def bruteforce(d: Day) -> None:
    """R-001 (+ R-007) : 8 tentatives en ~20 s sur 7 comptes."""
    ts = d.at(10, 52)
    for user in ["root", "admin", "test", "oracle", "ubuntu", "root", "pi", "guest"]:
        d.failed(ts, user, "203.0.113.7", invalid=user != "root")
        ts += timedelta(seconds=d.rng.uniform(2, 3))


def success(d: Day) -> None:
    """R-003 : 4 échecs lents (sous le seuil de R-001), puis le bon mot de passe."""
    ts = d.at(14, 20)
    for _ in range(4):
        d.failed(ts, "deploy", "203.0.113.50")
        ts += timedelta(seconds=d.rng.randint(15, 25))
    d.accepted(ts + timedelta(seconds=30), "password", "deploy", "203.0.113.50")


def scan(d: Day) -> None:
    """R-002 (+ R-006) : 30 chemins testés en ~25 s par un outil automatique."""
    ts = d.at(11, 15)
    d.request(ts, "198.51.100.23", "\\x16\\x03\\x01\\x00\\xa5", 400, "-")
    for path in WORDLIST:
        ts += timedelta(seconds=d.rng.uniform(0.5, 1.0))
        d.request(ts, "198.51.100.23", f"GET {path} HTTP/1.1", 404, "Mozilla/5.0 zgrab/0.x")


def weblogin(d: Day) -> None:
    """R-004 : 15 tentatives de connexion refusées sur le formulaire WordPress."""
    ts = d.at(12, 5)
    for _ in range(15):
        d.request(ts, "198.51.100.77", "POST /wp-login.php HTTP/1.1", 403, "python-requests/2.32")
        ts += timedelta(seconds=d.rng.uniform(1.5, 3))


def root(d: Day) -> None:
    """R-005 : connexion root réussie, en pleine nuit, depuis une IP inconnue."""
    d.accepted(d.at(3, 12, 44), "password", "root", "203.0.113.99")


def sensitive(d: Day) -> None:
    """R-006 : une seule requête, discrète, vers la configuration Git."""
    d.request(d.at(16, 40, 5), "198.51.100.150", "GET /.git/config HTTP/1.1", 404, "curl/8.5.0")


def spray(d: Day) -> None:
    """R-007 : un essai par compte, 6 comptes en 4 minutes (sous le seuil de R-001)."""
    ts = d.at(13, 0)
    for user in ["admin", "backup", "deploy", "git", "postgres", "www-data"]:
        d.failed(ts, user, "203.0.113.80", invalid=user != "deploy")
        ts += timedelta(seconds=40)


def distributed(d: Day) -> None:
    """R-008 : 6 IP différentes (botnet), un essai chacune sur le compte admin."""
    ts = d.at(15, 30)
    for i in range(6):
        d.failed(ts, "admin", f"203.0.113.{200 + i}", invalid=True)
        ts += timedelta(seconds=90)


ATTACKS: dict[str, Callable[[Day], None]] = {
    "bruteforce": bruteforce,
    "success": success,
    "scan": scan,
    "weblogin": weblogin,
    "root": root,
    "sensitive": sensitive,
    "spray": spray,
    "distributed": distributed,
}


# ================================================================================ Écriture
def write(path: Path, lines: list[Line]) -> None:
    lines.sort(key=lambda x: x[0])  # un journal est toujours chronologique
    path.write_text("".join(line + "\n" for _, line in lines), encoding="utf-8")
    print(f"{path} : {len(lines)} lignes")


def attack_list(text: str) -> list[str]:
    names = [n.strip() for n in text.split(",") if n.strip()]
    unknown = [n for n in names if n not in ATTACKS]
    if unknown:
        raise argparse.ArgumentTypeError(
            f"attaque inconnue : {', '.join(unknown)} (possibles : {', '.join(ATTACKS)})"
        )
    return names


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(description="Génère des journaux d'exemple pour mini-siem.")
    p.add_argument(
        "--attacks",
        type=attack_list,
        default=list(ATTACKS),
        help=f"attaques à inclure, séparées par des virgules ({', '.join(ATTACKS)})",
    )
    p.add_argument(
        "--date",
        type=date.fromisoformat,
        default=date(2026, 12, 14),
        help="journée simulée (défaut : 2026-12-14)",
    )
    p.add_argument("--seed", type=int, default=2026, help="graine du hasard (défaut : 2026)")
    p.add_argument(
        "--noise",
        type=float,
        default=1.0,
        help="multiplicateur du trafic web normal (défaut : 1.0)",
    )
    default_out = Path(__file__).resolve().parent.parent / "samples"
    p.add_argument("-o", "--out", type=Path, default=default_out, help="dossier de sortie")
    args = p.parse_args(argv)

    d = Day(args.date, args.seed)
    normal_traffic(d, args.noise)
    for name in args.attacks:
        ATTACKS[name](d)

    args.out.mkdir(parents=True, exist_ok=True)
    write(args.out / "auth.log", d.ssh)
    write(args.out / "access.log", d.web)


if __name__ == "__main__":
    main()
