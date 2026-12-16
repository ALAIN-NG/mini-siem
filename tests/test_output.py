import io
import json
from datetime import datetime, timedelta, timezone

from minisiem.cli import main
from minisiem.engine import Alert
from minisiem.output import clean, write_json, write_text
from minisiem.readers import Stats

T = datetime(2026, 12, 14, 10, 0, tzinfo=timezone(timedelta(hours=1)))


def alert(rule_id, severity, minute, sample="ligne"):
    return Alert(
        rule_id=rule_id,
        title="t",
        severity=severity,
        mitre=["T1110"],
        group={"src_ip": "203.0.113.7"},
        first_seen=T + timedelta(minutes=minute),
        last_seen=T + timedelta(minutes=minute + 1),
        count=5,
        samples=[sample],
    )


# T-13 : JSON valide, trié par gravité puis par heure, résumé exact
def test_json_sorted_and_summary():
    alerts = [
        alert("R-002", "medium", 1),
        alert("R-001", "high", 5),
        alert("R-003", "critical", 9),
        alert("R-001", "high", 2),
    ]
    stats = Stats(lines_read=10, lines_parsed=8, lines_skipped=2)
    buf = io.StringIO()
    write_json(buf, alerts, stats, "test")

    doc = json.loads(buf.getvalue())  # échoue si le JSON est invalide
    order = [(a["rule_id"], a["first_seen"][11:16]) for a in doc["alerts"]]
    assert order == [("R-003", "10:09"), ("R-001", "10:02"), ("R-001", "10:05"), ("R-002", "10:01")]
    assert doc["summary"]["alerts"] == 4
    assert doc["summary"]["by_severity"] == {"critical": 1, "high": 2, "medium": 1}
    assert doc["summary"]["lines_skipped"] == 2


# ENF-08 : une séquence d'échappement dans un log n'atteint jamais le terminal
def test_terminal_injection_is_cleaned():
    evil = "Failed password for \x1b[2J\x1b[31mroot\x07 from 203.0.113.7"
    assert clean(evil) == "Failed password for root from 203.0.113.7"
    buf = io.StringIO()
    write_text(buf, [alert("R-001", "high", 0, sample=evil)], Stats())
    assert "\x1b" not in buf.getvalue() and "\x07" not in buf.getvalue()


def test_text_no_alert():
    buf = io.StringIO()
    write_text(buf, [], Stats(lines_read=3, lines_parsed=3))
    assert "Aucune alerte." in buf.getvalue()


# Codes de sortie de la commande
def test_exit_codes(tmp_path):
    log = tmp_path / "auth.log"
    log.write_text(
        "Dec 14 10:00:00 h sshd[1]: Accepted password for alain from 192.0.2.10 port 1 ssh2\n"
    )
    assert main(["--year", "2026", str(log)]) == 0  # aucune alerte
    assert main([str(tmp_path / "absent.log")]) == 3  # fichier absent
    assert main(["-r", str(tmp_path), str(log)]) == 2  # aucune règle
