import time
from datetime import datetime, timedelta, timezone

import pytest

from minisiem.event import Event
from minisiem.rules import Equals, Not, Regex, RuleError, _condition, load_rule

T = datetime(2026, 12, 14, 10, 0, tzinfo=timezone(timedelta(hours=1)))


def web(path, status=404, ip="198.51.100.23"):
    return Event(
        timestamp=T,
        source="web",
        host="",
        action="http_request",
        src_ip=ip,
        status=status,
        path=path,
    )


def cond(yaml_value):
    return _condition(yaml_value, "test")


# T-16 : regex
def test_regex():
    c = cond({"regex": r"^/(\.env|\.git/)"})
    assert isinstance(c, Regex)
    assert c.test("/.env") and c.test("/.git/config")
    assert not c.test("/index.html") and not c.test(None)


def test_regex_on_number():
    c = cond({"regex": r"^4\d\d$"})  # toutes les erreurs 4xx
    assert c.test(404) and c.test(401) and not c.test(200)


# T-17 : not (liste blanche)
def test_not():
    c = cond({"not": ["192.0.2.10", "192.0.2.11"]})
    assert isinstance(c, Not)
    assert not c.test("192.0.2.10")
    assert c.test("203.0.113.7")


def test_v1_forms_unchanged():
    assert cond("ssh") == Equals(("ssh",))
    assert cond([401, 403]) == Equals((401, 403))


# T-18 : erreurs claires
@pytest.mark.parametrize(
    "value, message",
    [
        ({"regex": "[a-"}, "expression régulière invalide"),
        ({"like": "x"}, "opérateur inconnu"),
        ({"regex": "a", "not": ["b"]}, "un seul opérateur"),
        ({"regex": 42}, "regex doit être un texte"),
    ],
)
def test_invalid_conditions(value, message):
    with pytest.raises(RuleError, match=message):
        cond(value)


# T-19 : ReDoS
@pytest.mark.parametrize("pattern", [r"(a+)+$", r"(\w+\s?)*$", r"(x*)*y", r"(ab+){2,}"])
def test_dangerous_patterns_refused(pattern):
    with pytest.raises(RuleError, match="ReDoS"):
        cond({"regex": pattern})


def test_huge_line_is_fast():
    c = cond({"regex": r"wp-login\.php$"})
    start = time.perf_counter()
    c.test("/" + "a" * 100_000 + "wp-login.php")
    assert time.perf_counter() - start < 0.1


# Les opérateurs dans une vraie règle chargée depuis YAML
def test_rule_with_operators(tmp_path):
    p = tmp_path / "r.yml"
    p.write_text(
        "id: R-900\ntitle: t\nseverity: low\ntype: threshold\n"
        "match:\n"
        "  source: web\n"
        "  path: { regex: '^/(\\.env|\\.git/)' }\n"
        "  src_ip: { not: [192.0.2.10] }\n"
        "group_by: src_ip\nthreshold: 1\nwindow: 10m\n"
    )
    rule = load_rule(p)
    assert rule.match.matches(web("/.env"))
    assert not rule.match.matches(web("/.env", ip="192.0.2.10"))  # liste blanche
    assert not rule.match.matches(web("/index.html"))
