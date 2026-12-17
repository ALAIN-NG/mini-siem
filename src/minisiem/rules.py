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


MAX_REGEX_INPUT = 2000  # un texte plus long est tronqué avant la recherche (anti-ReDoS)

# Groupe contenant + ou *, lui-même suivi de +, * ou { : forme typique du ReDoS, ex. (a+)+
_NESTED_QUANTIFIER = re.compile(r"\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)[+*{]")


@dataclass(frozen=True)
class Equals:
    """Valeur égale à l'une des valeurs listées (forme de la v1.0)."""

    values: tuple[Any, ...]

    def test(self, value: Any) -> bool:
        return value in self.values


@dataclass(frozen=True)
class Not:
    """Valeur différente de toutes les valeurs listées (liste blanche)."""

    values: tuple[Any, ...]

    def test(self, value: Any) -> bool:
        return value not in self.values


@dataclass(frozen=True)
class Regex:
    """Le motif est trouvé dans la valeur (convertie en texte et tronquée)."""

    pattern: re.Pattern[str]

    def test(self, value: Any) -> bool:
        if value is None:
            return False
        return self.pattern.search(str(value)[:MAX_REGEX_INPUT]) is not None


Condition = Equals | Not | Regex


@dataclass(frozen=True)
class Matcher:
    """Conditions toutes obligatoires : champ de l'Event → condition."""

    conditions: dict[str, Condition]

    def matches(self, ev: Event) -> bool:
        return all(cond.test(getattr(ev, f)) for f, cond in self.conditions.items())


def _as_tuple(value: Any) -> tuple[Any, ...]:
    return tuple(value) if isinstance(value, list) else (value,)


def _condition(value: Any, where: str) -> Condition:
    """Transforme la valeur YAML d'un champ en condition."""
    if not isinstance(value, dict):
        return Equals(_as_tuple(value))  # forme v1.0 : valeur ou liste
    if len(value) != 1:
        raise RuleError(f"{where} : un seul opérateur par champ (regex ou not)")
    ((op, arg),) = value.items()

    if op == "not":
        return Not(_as_tuple(arg))
    if op == "regex":
        if not isinstance(arg, str):
            raise RuleError(f"{where} : regex doit être un texte entre apostrophes")
        if _NESTED_QUANTIFIER.search(arg):
            raise RuleError(
                f"{where} : motif refusé {arg!r} — quantificateur imbriqué, "
                "risque de ReDoS (ex. (a+)+ : réécrivez sans groupe répété)"
            )
        try:
            return Regex(re.compile(arg))
        except re.error as e:
            raise RuleError(f"{where} : expression régulière invalide {arg!r} ({e})") from None
    raise RuleError(f"{where} : opérateur inconnu {op!r} (attendu : regex ou not)")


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
    return Matcher(
        {
            _field(key, f"{where}.{key}"): _condition(value, f"{where}.{key}")
            for key, value in data.items()
        }
    )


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
