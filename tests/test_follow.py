"""T-26 à T-28 : mode temps réel (--follow) et sortie JSON Lines."""

import io
import json
import os
import sys

import pytest

from minisiem.cli import DEFAULT_RULES, main
from minisiem.engine import Engine
from minisiem.follow import Tail, follow
from minisiem.output import write_jsonl
from minisiem.readers import Stats, parser_for
from minisiem.rules import load_rules


def failed(n, ip="203.0.113.7"):
    return f"Dec 14 10:52:{n:02d} srv sshd[1]: Failed password for root from {ip} port 1 ssh2\n"


# --- Tail : lire ce qui est ajouté -----------------------------------------------------
def test_tail_reads_only_new_lines(tmp_path):
    log = tmp_path / "auth.log"
    log.write_text(failed(0))  # contenu existant : ignoré (départ en fin de fichier)
    tail = Tail(str(log))
    assert tail.read_new_lines() == []
    with log.open("a") as f:
        f.write(failed(1) + failed(2))
    assert tail.read_new_lines() == [failed(1), failed(2)]
    assert tail.read_new_lines() == []  # rien de neuf
    tail.close()


def test_tail_from_start(tmp_path):
    log = tmp_path / "auth.log"
    log.write_text(failed(0))
    tail = Tail(str(log), from_start=True)
    assert tail.read_new_lines() == [failed(0)]
    tail.close()


def test_tail_waits_for_complete_line(tmp_path):
    log = tmp_path / "auth.log"
    log.write_text("")
    tail = Tail(str(log))
    with log.open("a") as f:
        f.write("Dec 14 10:52:00 srv sshd[1]: Failed pass")  # écriture en cours
    assert tail.read_new_lines() == []
    with log.open("a") as f:
        f.write("word for root from 203.0.113.7 port 1 ssh2\n")
    assert tail.read_new_lines() == [failed(0)]  # la ligne entière, une seule fois
    tail.close()


# T-27 : rotation (logrotate) et remise à zéro
@pytest.mark.skipif(
    sys.platform == "win32", reason="Windows interdit de renommer un fichier ouvert"
)
def test_tail_follows_rotation(tmp_path):
    log = tmp_path / "auth.log"
    log.write_text("")
    tail = Tail(str(log))
    os.rename(log, tmp_path / "auth.log.1")  # logrotate renomme…
    assert tail.read_new_lines() == []
    log.write_text(failed(5))  # …puis crée un nouveau fichier
    assert tail.read_new_lines() == []  # rotation détectée : réouverture
    assert tail.read_new_lines() == [failed(5)]  # nouveau fichier lu depuis le début
    tail.close()


def test_tail_truncation(tmp_path):
    log = tmp_path / "auth.log"
    log.write_text(failed(0) + failed(1))
    tail = Tail(str(log))
    log.write_text("")  # fichier vidé
    tail.read_new_lines()
    with log.open("a") as f:
        f.write(failed(2))
    assert tail.read_new_lines() == [failed(2)]
    tail.close()


# T-26 : la boucle alerte pendant que le fichier grandit
def test_follow_alerts_as_lines_arrive(tmp_path):
    log = tmp_path / "auth.log"
    log.write_text("")
    alerts, stats = [], Stats()
    sleeps = []

    def fake_sleep(_):
        # Pendant la « pause », un attaquant écrit 5 échecs dans le journal
        sleeps.append(1)
        if len(sleeps) == 1:
            with log.open("a") as f:
                f.write("".join(failed(i) for i in range(5)))

    follow(
        [(Tail(str(log)), parser_for("ssh", year=2026))],
        Engine(load_rules(DEFAULT_RULES)),
        alerts.append,
        stats,
        should_stop=lambda: len(sleeps) >= 3,  # arrêt après 3 pauses : jamais de boucle infinie
        sleep=fake_sleep,
    )
    assert [a.rule_id for a in alerts] == ["R-001"]
    assert stats.lines_parsed == 5


# T-28 : JSON Lines et options incompatibles
def test_jsonl_one_alert_per_line(tmp_path):
    log = tmp_path / "auth.log"
    log.write_text("".join(failed(i, ip=f"203.0.113.{i % 2}") for i in range(10)))
    out = tmp_path / "alerts.jsonl"
    assert main(["--year", "2026", "-o", "jsonl", "-f", str(out), str(log)]) == 1
    lines = out.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2  # une alerte R-001 par IP
    assert {json.loads(line)["group"]["src_ip"] for line in lines} == {"203.0.113.0", "203.0.113.1"}


def test_write_jsonl_empty():
    buf = io.StringIO()
    write_jsonl(buf, [])
    assert buf.getvalue() == ""


@pytest.mark.parametrize(
    "args",
    [["--follow", "-o", "json", "x.log"], ["--follow", "-"]],
)
def test_follow_incompatible_options(args):
    with pytest.raises(SystemExit) as e:
        main(args)
    assert e.value.code == 2


def test_follow_empty_file_needs_type(tmp_path, capsys):
    log = tmp_path / "vide.log"
    log.write_text("")
    assert main(["--follow", str(log)]) == 3
    assert "précisez --type" in capsys.readouterr().err
