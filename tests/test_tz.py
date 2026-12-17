import argparse
import json
from datetime import datetime, timedelta

import pytest

from minisiem.cli import main, parse_tz
from tests.test_end_to_end import LOGS

DEC = datetime(2026, 12, 14, 12, 0)
JUL = datetime(2026, 7, 14, 12, 0)


@pytest.mark.parametrize(
    "text, offset",
    [("UTC", 0), ("z", 0), ("+01:00", 60), ("-05:30", -330), ("+0100", 60)],
)
def test_fixed_offsets(text, offset):
    assert parse_tz(text).utcoffset(DEC) == timedelta(minutes=offset)


def test_iana_names_and_daylight_saving():
    assert parse_tz("Africa/Douala").utcoffset(DEC) == timedelta(hours=1)
    paris = parse_tz("Europe/Paris")
    assert paris.utcoffset(DEC) == timedelta(hours=1)  # heure d'hiver
    assert paris.utcoffset(JUL) == timedelta(hours=2)  # heure d'été


@pytest.mark.parametrize("bad", ["Mars/Olympus", "+25:00", "../../etc/passwd", "1h"])
def test_invalid(bad):
    with pytest.raises(argparse.ArgumentTypeError, match="fuseau horaire inconnu"):
        parse_tz(bad)


# T-15 : les mêmes journaux lus en UTC ou en +01:00 → exactement 1 h d'écart
def test_tz_shifts_ssh_alerts(tmp_path):
    def first_seen(tz):
        out = tmp_path / f"{tz.replace('+', 'p').replace(':', '')}.json"
        main(["--year", "2026", "--tz", tz, "-o", "json", "-f", str(out), *LOGS])
        doc = json.loads(out.read_text(encoding="utf-8"))
        r001 = next(a for a in doc["alerts"] if a["rule_id"] == "R-001")
        return datetime.fromisoformat(r001["first_seen"])

    assert first_seen("UTC") - first_seen("+01:00") == timedelta(hours=1)


def test_invalid_tz_exit_code():
    with pytest.raises(SystemExit) as e:
        main(["--tz", "Mars/Olympus", *LOGS])
    assert e.value.code == 2
