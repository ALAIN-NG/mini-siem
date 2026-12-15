from datetime import datetime, timedelta, timezone

from minisiem.parsers.web import parse_line

WAT = timezone(timedelta(hours=1))


# T-04 : ligne combined classique
def test_combined_404():
    ev = parse_line(
        '198.51.100.23 - - [14/Dec/2026:10:55:02 +0100] "GET /wp-login.php HTTP/1.1" '
        '404 162 "-" "Mozilla/5.0 zgrab/0.x"'
    )
    assert ev is not None
    assert ev.src_ip == "198.51.100.23"
    assert ev.method == "GET" and ev.path == "/wp-login.php"
    assert ev.status == 404
    assert ev.user_agent == "Mozilla/5.0 zgrab/0.x"
    assert ev.timestamp == datetime(2026, 12, 14, 10, 55, 2, tzinfo=WAT)


# Requête de scanner non HTTP : gardée, sans méthode ni chemin
def test_garbage_request_is_kept():
    ev = parse_line(
        '203.0.113.9 - - [14/Dec/2026:10:56:00 +0100] "\\x16\\x03\\x01" 400 157 "-" "-"'
    )
    assert ev is not None
    assert ev.status == 400 and ev.method is None and ev.path is None


# T-05 (web) : lignes inutilisables → None, jamais d'exception
def test_garbage_lines():
    bad_date = '1.2.3.4 - - [99/Foo/2026:10:55:02 +0100] "GET / HTTP/1.1" 200 1 "-" "-"'
    for line in ["", "pas un log", bad_date]:
        assert parse_line(line) is None
