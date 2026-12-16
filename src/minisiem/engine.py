"""Moteur de détection : applique les règles aux événements, dans l'ordre du temps."""

from collections import deque
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from minisiem.event import Event
from minisiem.rules import Rule

MAX_SAMPLES = 3


@dataclass
class Alert:
    rule_id: str
    title: str
    severity: str
    mitre: list[str]
    group: dict[str, Any]
    first_seen: datetime
    last_seen: datetime
    count: int
    samples: list[str]
    unit: str = "événements"


class Engine:
    def __init__(self, rules: list[Rule]) -> None:
        self.rules = rules
        # Pour chaque règle : un état par groupe (ex. par adresse IP)
        self._queues: dict[str, dict[Any, deque[Event]]] = {r.id: {} for r in rules}
        self._muted: dict[str, dict[Any, datetime]] = {r.id: {} for r in rules}

    def run(self, events: Iterable[Event]) -> Iterator[Alert]:
        """Passe chaque événement à chaque règle ; produit les alertes au fil de l'eau."""
        for ev in events:
            yield from self.process(ev)

    def process(self, ev: Event) -> list[Alert]:
        alerts = []
        for rule in self.rules:
            check = self._threshold if rule.type == "threshold" else self._sequence
            alert = check(rule, ev)
            if alert:
                alerts.append(alert)
        return alerts

    # --- règle de seuil -------------------------------------------------------------
    def _threshold(self, rule: Rule, ev: Event) -> Alert | None:
        if not rule.match.matches(ev):
            return None
        key = getattr(ev, rule.group_by)
        if key is None:
            return None
        now = ev.timestamp

        muted_until = self._muted[rule.id].get(key)
        if muted_until and now < muted_until:  # anti-doublons (EF-09)
            return None

        q = self._queues[rule.id].setdefault(key, deque())
        q.append(ev)
        while now - q[0].timestamp > rule.window:  # fenêtre glissante
            q.popleft()

        n = len({getattr(e, rule.distinct) for e in q}) if rule.distinct else len(q)
        if n < rule.threshold:
            return None

        alert = self._alert(rule, key, q[0].timestamp, now, n, [e.raw for e in q])
        q.clear()
        self._muted[rule.id][key] = now + rule.window
        return alert

    # --- règle de séquence ----------------------------------------------------------
    def _sequence(self, rule: Rule, ev: Event) -> Alert | None:
        is_first, is_then = rule.first.matches(ev), rule.then.matches(ev)
        if not (is_first or is_then):
            return None
        key = getattr(ev, rule.group_by)
        if key is None:
            return None
        now = ev.timestamp

        q = self._queues[rule.id].setdefault(key, deque())
        while q and now - q[0].timestamp > rule.within:
            q.popleft()

        if is_first:
            q.append(ev)
            return None
        if len(q) >= rule.min_count:  # is_then, et assez d'échecs récents
            alert = self._alert(
                rule, key, q[0].timestamp, now, len(q) + 1, [q[0].raw, q[-1].raw, ev.raw]
            )
            q.clear()
            return alert
        return None

    def _alert(
        self, rule: Rule, key: Any, first: datetime, last: datetime, count: int, raws: list[str]
    ) -> Alert:
        return Alert(
            rule_id=rule.id,
            title=rule.title,
            severity=rule.severity,
            mitre=list(rule.mitre),
            group={rule.group_by: key},
            first_seen=first,
            last_seen=last,
            count=count,
            samples=raws[:MAX_SAMPLES],
            unit="valeurs distinctes" if rule.distinct else "événements",
        )
