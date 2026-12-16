from datetime import timedelta, timezone
from itertools import pairwise

import pytest

from minisiem.readers import Stats, detect_type, merge, open_log

WAT = timezone(timedelta(hours=1))  # fuseau fixé : le test doit donner le même résultat partout

SSH = [
    "Dec 14 10:52:01 alain-dell sshd[1]: Failed password for root from 203.0.113.7 port 1 ssh2\n",
    "Dec 14 10:52:01 alain-dell CRON[2]: pam_unix(cron:session): session opened\n",
    "Dec 14 10:53:12 alain-dell sshd[3]: Accepted password for alain "
    "from 203.0.113.7 port 2 ssh2\n",
]
WEB = [
    '198.51.100.23 - - [14/Dec/2026:10:52:30 +0100] "GET / HTTP/1.1" 200 10 "-" "curl"\n',
    '198.51.100.23 - - [14/Dec/2026:10:55:02 +0100] "GET /x HTTP/1.1" 404 10 "-" "curl"\n',
]


# T-06 : le type de chaque fichier est reconnu
def test_detect_type():
    assert detect_type(SSH) == "ssh"
    assert detect_type(WEB) == "web"
    assert detect_type(["n'importe quoi\n"]) is None


# T-07 : deux fichiers entremêlés → un seul flux dans l'ordre du temps, et compteurs justes
def test_merge_chronological(tmp_path):
    (tmp_path / "auth.log").write_text("".join(SSH))
    (tmp_path / "access.log").write_text("".join(WEB))
    stats = Stats()

    streams = [
        open_log(str(tmp_path / "auth.log"), year=2026, tz=WAT, stats=stats),
        open_log(str(tmp_path / "access.log"), stats=stats),
    ]
    events = list(merge(streams))

    assert [e.source for e in events] == ["ssh", "web", "ssh", "web"]
    assert all(a.timestamp <= b.timestamp for a, b in pairwise(events))
    assert (stats.lines_read, stats.lines_parsed, stats.lines_skipped) == (5, 4, 1)  # CRON ignorée


# Format inconnu → erreur immédiate et claire
def test_unknown_format(tmp_path):
    p = tmp_path / "bizarre.txt"
    p.write_text("bonjour\nau revoir\n")
    with pytest.raises(ValueError, match="format de log non reconnu"):
        open_log(str(p))


# Octets invalides : remplacés, pas de plantage
def test_invalid_bytes(tmp_path):
    p = tmp_path / "auth.log"
    p.write_bytes(SSH[0].encode() + b"\xff\xfe garbage\n")
    events = list(open_log(str(p), year=2026))
    assert len(events) == 1
