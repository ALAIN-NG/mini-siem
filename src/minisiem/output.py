"""Mise en forme des alertes : texte pour l'analyste, JSON et JSON Lines pour les machines."""

import json
import re
from collections import Counter
from typing import Any, TextIO

from minisiem.engine import Alert
from minisiem.readers import Stats
from minisiem.rules import SEVERITIES, Rule

# critical en premier : rang 0
_RANK = {s: i for i, s in enumerate(reversed(SEVERITIES))}
_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
_CTRL = re.compile(r"[\x00-\x1f\x7f]")


def clean(text: str) -> str:
    """Retire séquences d'échappement et caractères de contrôle (données de l'attaquant !)."""
    return _CTRL.sub("", _ANSI.sub("", text))


def sort_alerts(alerts: list[Alert]) -> list[Alert]:
    """Plus grave d'abord, puis dans l'ordre chronologique."""
    return sorted(alerts, key=lambda a: (_RANK[a.severity], a.first_seen))


def summary(alerts: list[Alert], stats: Stats) -> dict[str, Any]:
    by_sev = Counter(a.severity for a in alerts)
    return {
        "lines_read": stats.lines_read,
        "lines_parsed": stats.lines_parsed,
        "lines_skipped": stats.lines_skipped,
        "alerts": len(alerts),
        "by_severity": {s: by_sev[s] for s in reversed(SEVERITIES) if by_sev[s]},
    }


def alert_to_dict(a: Alert) -> dict[str, Any]:
    return {
        "rule_id": a.rule_id,
        "title": a.title,
        "severity": a.severity,
        "mitre": a.mitre,
        "group": a.group,
        "first_seen": a.first_seen.isoformat(),
        "last_seen": a.last_seen.isoformat(),
        "count": a.count,
        "unit": a.unit,
        "samples": [clean(s) for s in a.samples],
    }


# --- JSON : un seul document, écrit à la fin ------------------------------------------
def write_json(out: TextIO, alerts: list[Alert], stats: Stats, version: str) -> None:
    doc = {
        "tool": "mini-siem",
        "version": version,
        "summary": summary(alerts, stats),
        "alerts": [alert_to_dict(a) for a in sort_alerts(alerts)],
    }
    json.dump(doc, out, indent=2, ensure_ascii=False)
    out.write("\n")


# --- JSON Lines : une alerte = une ligne, écrite immédiatement -------------------------
def write_alert_jsonl(out: TextIO, a: Alert) -> None:
    out.write(json.dumps(alert_to_dict(a), ensure_ascii=False) + "\n")
    out.flush()  # en temps réel, chaque alerte doit partir tout de suite


def write_jsonl(out: TextIO, alerts: list[Alert]) -> None:
    for a in sort_alerts(alerts):
        write_alert_jsonl(out, a)


# --- Texte -----------------------------------------------------------------------------
def write_alert_text(out: TextIO, a: Alert) -> None:
    group = "  ".join(f"{k}={clean(str(v))}" for k, v in a.group.items())
    period = f"{a.first_seen:%Y-%m-%d %H:%M:%S} → {a.last_seen:%H:%M:%S}"
    mitre = f"  MITRE {', '.join(a.mitre)}" if a.mitre else ""
    out.write(f"{'[' + a.severity.upper() + ']':<11}{a.rule_id} {a.title}\n")
    out.write(f"{'':11}{group}  {period}  ({a.count} {a.unit}){mitre}\n")
    out.write(f"{'':11}ex. : {clean(a.samples[0])[:120]}\n\n")
    out.flush()


def write_summary(out: TextIO, alerts: list[Alert], stats: Stats) -> None:
    s = summary(alerts, stats)
    detail = ", ".join(f"{n} {sev}" for sev, n in s["by_severity"].items())
    verdict = f"Alertes : {s['alerts']} ({detail})" if alerts else "Aucune alerte."
    out.write(
        f"Lignes : {s['lines_read']} lues, {s['lines_parsed']} reconnues, "
        f"{s['lines_skipped']} ignorées — {verdict}\n"
    )


def write_text(out: TextIO, alerts: list[Alert], stats: Stats) -> None:
    for a in sort_alerts(alerts):
        write_alert_text(out, a)
    write_summary(out, alerts, stats)


# --- Règles ----------------------------------------------------------------------------
def write_rules(out: TextIO, rules: list[Rule]) -> None:
    """Tableau des règles chargées et couverture MITRE ATT&CK."""
    out.write(f"{'ID':<7}{'GRAVITÉ':<10}{'TYPE':<11}{'TITRE':<46}MITRE\n")
    for r in rules:
        title = r.title if len(r.title) <= 44 else r.title[:43] + "…"
        out.write(f"{r.id:<7}{r.severity:<10}{r.type:<11}{title:<46}{', '.join(r.mitre)}\n")
    techniques = sorted({t for r in rules for t in r.mitre})
    out.write(
        f"\n{len(rules)} règles — {len(techniques)} techniques MITRE ATT&CK : "
        f"{', '.join(techniques)}\n"
    )
