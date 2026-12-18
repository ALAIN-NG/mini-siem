"""T-29 : générateur paramétrable et script de rejeu."""

import json
import subprocess
import sys
from pathlib import Path

from minisiem.cli import main

SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"


def generate(out, *args):
    subprocess.run(
        [sys.executable, str(SCRIPTS / "make_samples.py"), "-o", str(out), *args],
        check=True,
        capture_output=True,
    )


def rules_triggered(folder, tmp_path):
    report = tmp_path / "report.json"
    logs = [str(folder / "auth.log"), str(folder / "access.log")]
    main(["--year", "2026", "-o", "json", "-f", str(report), *logs])
    return {a["rule_id"] for a in json.loads(report.read_text(encoding="utf-8"))["alerts"]}


def test_single_attack(tmp_path):
    generate(tmp_path / "root", "--attacks", "root")
    assert rules_triggered(tmp_path / "root", tmp_path) == {"R-005"}


def test_no_attack_no_alert(tmp_path):
    generate(tmp_path / "calme", "--attacks", "")
    assert rules_triggered(tmp_path / "calme", tmp_path) == set()  # zéro faux positif


def test_same_seed_same_files(tmp_path):
    generate(tmp_path / "a", "--seed", "7")
    generate(tmp_path / "b", "--seed", "7")
    generate(tmp_path / "c", "--seed", "8")
    a, b, c = (tmp_path / x / "auth.log" for x in "abc")
    assert a.read_bytes() == b.read_bytes()
    assert a.read_bytes() != c.read_bytes()


def test_noise_scales_web_traffic(tmp_path):
    generate(tmp_path / "x1", "--attacks", "")
    generate(tmp_path / "x5", "--attacks", "", "--noise", "5")
    n1 = len((tmp_path / "x1" / "access.log").read_text().splitlines())
    n5 = len((tmp_path / "x5" / "access.log").read_text().splitlines())
    assert n5 > 4 * n1


def test_unknown_attack_is_refused(tmp_path):
    result = subprocess.run(
        [
            sys.executable,
            str(SCRIPTS / "make_samples.py"),
            "--attacks",
            "ddos",
            "-o",
            str(tmp_path),
        ],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 2 and "attaque inconnue" in result.stderr


def test_replay_copies_everything(tmp_path):
    src = SCRIPTS.parent / "samples" / "auth.log"
    dest = tmp_path / "live.log"
    subprocess.run(
        [
            sys.executable,
            str(SCRIPTS / "replay.py"),
            str(src),
            str(dest),
            "--speed",
            "1000000",
            "--max-pause",
            "0",
            "--year",
            "2026",
        ],
        check=True,
        capture_output=True,
    )
    assert dest.read_bytes() == src.read_bytes()
