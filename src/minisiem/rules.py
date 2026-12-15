"""Chargement et validation des règles de détection YAML."""

import dataclasses
import re
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from typing import Any

import yaml

from minisiem.event import Event

SEVERITIES = ("low", "medium", "high", "critical")
EVENT_FIELDS = {f.name for f in dataclasses.fields(Event)}
_DURATION = re.compile(r"^(\d+)([smh])$")


class RuleError(ValueError):
    """Règle invalide : le message indique le fichier et le champ en cause."""


@dataclass(frozen=True)
class Matcher:
    """Conditions toutes obligatoires : champ de l'Event → valeurs acceptées."""

    conditions: dict[str, tuple[Any, ...]]

    def matches(self, ev: Event) -> bool:
        return all(getattr(ev, f) in allowed for f, allowed in self.conditions.items())


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    type: str  # "threshold" | "sequence"
    group_by: str
    description: str = ""
    mitre: tuple[str, ...] = ()
    # type threshold
    match: Matcher | None = None
    threshold: int = 0
    window: timedelta = timedelta(0)
    distinct: str | None = None
    # type sequence
    first: Matcher | None = None
    min_count: int = 1
    then: Matcher | None = None
    within: timedelta = timedelta(0)


def _duration(value: Any, where: str) -> timedelta:
    m = _DURATION.match(str(value))
    if not m:
        raise RuleError(f"{where} : durée invalide {value!r} (ex. 90s, 5m, 1h)")
    n, unit = int(m[1]), m[2]
    return timedelta(**{{"s": "seconds", "m": "minutes", "h": "hours"}[unit]: n})


def _positive_int(value: Any, where: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise RuleError(f"{where} : entier positif attendu, reçu {value!r}")
    return value


def _field(name: Any, where: str) -> str:
    if name not in EVENT_FIELDS:
        raise RuleError(
            f"{where} : champ inconnu {name!r} (champs possibles : {sorted(EVENT_FIELDS)})"
        )
    return name


def _matcher(data: Any, where: str) -> Matcher:
    if not isinstance(data, dict) or not data:
        raise RuleError(f"{where} : bloc de conditions attendu (ex. source: ssh)")
    conditions = {}
    for key, value in data.items():
        _field(key, f"{where}.{key}")
        conditions[key] = tuple(value) if isinstance(value, list) else (value,)
    return Matcher(conditions)


def load_rule(path: Path) -> Rule:
    """Lit et valide UNE règle. Lève RuleError avec un message précis."""
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))  # JAMAIS yaml.load
    except yaml.YAMLError as e:
        raise RuleError(f"{path} : YAML invalide ({e.__class__.__name__})") from e
    if not isinstance(data, dict):
        raise RuleError(f"{path} : le fichier doit décrire une règle (clé: valeur)")

    def req(key: str) -> Any:
        if key not in data:
            raise RuleError(f"{path} : champ obligatoire manquant : {key}")
        return data[key]

    severity = req("severity")
    if severity not in SEVERITIES:
        raise RuleError(
            f"{path} : severity invalide {severity!r} (attendu : {', '.join(SEVERITIES)})"
        )
    common = dict(
        id=str(req("id")),
        title=str(req("title")),
        severity=severity,
        type=req("type"),
        group_by=_field(req("group_by"), f"{path} : group_by"),
        description=str(data.get("description", "")),
        mitre=tuple(data.get("mitre", [])),
    )

    if common["type"] == "threshold":
        distinct = data.get("distinct")
        return Rule(
            **common,
            match=_matcher(req("match"), f"{path} : match"),
            threshold=_positive_int(req("threshold"), f"{path} : threshold"),
            window=_duration(req("window"), f"{path} : window"),
            distinct=_field(distinct, f"{path} : distinct") if distinct else None,
        )
    if common["type"] == "sequence":
        first, then = req("first"), req("then")
        if not isinstance(first, dict) or not isinstance(then, dict):
            raise RuleError(f"{path} : first et then doivent contenir un bloc match")
        return Rule(
            **common,
            first=_matcher(first.get("match"), f"{path} : first.match"),
            min_count=_positive_int(first.get("min_count", 1), f"{path} : first.min_count"),
            then=_matcher(then.get("match"), f"{path} : then.match"),
            within=_duration(req("within"), f"{path} : within"),
        )
    raise RuleError(f"{path} : type invalide {common['type']!r} (attendu : threshold ou sequence)")


def load_rules(directory: Path) -> list[Rule]:
    """Charge toutes les règles *.yml d'un dossier, triées par id. Refuse les id en double."""
    rules = [load_rule(p) for p in sorted(directory.glob("*.yml"))]
    if not rules:
        raise RuleError(f"{directory} : aucune règle *.yml trouvée")
    seen: dict[str, Rule] = {}
    for r in rules:
        if r.id in seen:
            raise RuleError(f"{directory} : identifiant de règle en double : {r.id}")
        seen[r.id] = r
    return sorted(rules, key=lambda r: r.id)
