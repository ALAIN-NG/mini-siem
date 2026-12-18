import pytest

from minisiem.cli import main


def test_list_rules(capsys):
    assert main(["--list-rules"]) == 0
    out = capsys.readouterr().out
    assert "R-001" in out and "R-008" in out
    assert "8 règles — 7 techniques MITRE ATT&CK" in out


def test_check_rules_valid(capsys):
    assert main(["--check-rules"]) == 0
    assert "8 règles valides" in capsys.readouterr().out


def test_check_rules_invalid(tmp_path, capsys):
    (tmp_path / "bad.yml").write_text("id: R-999\ntitle: t\nseverity: urgent\n")
    assert main(["--check-rules", "-r", str(tmp_path)]) == 2
    assert "severity invalide" in capsys.readouterr().err


def test_file_required_otherwise():
    with pytest.raises(SystemExit) as e:
        main([])
    assert e.value.code == 2
