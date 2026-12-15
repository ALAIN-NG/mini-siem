from datetime import datetime, timedelta, timezone

from minisiem.parsers.ssh import parse_line

WAT = timezone(timedelta(hours=1))  # heure de Yaoundé, fixée pour des tests reproductibles


# T-01 : échec de mot de passe classique
def test_failed_password():
    ev = parse_line(
        "Dec 14 10:52:01 alain-dell sshd[2381]: Failed password for root "
        "from 203.0.113.7 port 51234 ssh2",
        year=2026,
        tz=WAT,
    )
    assert ev is not None
    assert ev.action == "auth_failure"
    assert ev.user == "root"
    assert ev.src_ip == "203.0.113.7"
    assert ev.host == "alain-dell"
    assert ev.timestamp == datetime(2026, 12, 14, 10, 52, 1, tzinfo=WAT)


# T-02 : "invalid user" retiré du nom, et connexion réussie par clé
def test_invalid_user_and_accepted():
    ev = parse_line(
        "Dec 14 10:52:03 alain-dell sshd[2381]: Failed password for invalid user admin "
        "from 203.0.113.7 port 51236 ssh2",
        year=2026,
        tz=WAT,
    )
    assert ev.user == "admin" and ev.action == "auth_failure"

    ev = parse_line(
        "Dec 14 10:53:12 alain-dell sshd-session[2402]: Accepted publickey for alain "
        "from 203.0.113.7 port 51250 ssh2",
        year=2026,
        tz=WAT,
    )
    assert ev.action == "auth_success" and ev.user == "alain"

    ev = parse_line(
        "Dec 14 10:52:09 alain-dell sshd[2390]: Invalid user oracle from 203.0.113.7 port 51240",
        year=2026,
        tz=WAT,
    )
    assert ev.action == "invalid_user" and ev.user == "oracle"


# T-03 : même événement aux deux formats → même horodatage
def test_classic_and_iso_same_time():
    classic = parse_line(
        "Dec 14 10:52:01 alain-dell sshd[1]: Failed password for root from 203.0.113.7 port 1 ssh2",
        year=2026,
        tz=WAT,
    )
    iso = parse_line(
        "2026-12-14T10:52:01.000000+01:00 alain-dell sshd[1]: Failed password for root "
        "from 203.0.113.7 port 1 ssh2",
    )
    assert classic.timestamp == iso.timestamp


# T-05 (partie SSH) : lignes inutilisables → None, jamais d'exception
def test_garbage_lines():
    for line in [
        "",
        "Dec 14 10:52",  # tronquée
        "Dec 14 10:52:01 alain-dell CRON[99]: pam_unix(cron:session): opened",  # pas sshd
        "Dec 14 10:52:01 alain-dell sshd[1]: Connection closed by 203.0.113.7",  # sshd non suivi
        "Feb 30 10:52:01 alain-dell sshd[1]: Failed password for root from 1.2.3.4 port 1 ssh2",
    ]:
        assert parse_line(line, year=2026) is None
