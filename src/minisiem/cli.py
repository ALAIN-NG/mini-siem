"""Commande mini-siem : options, orchestration, codes de sortie."""

import argparse
import re
import sys
from datetime import UTC, timedelta, timezone, tzinfo
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from minisiem import __version__
from minisiem.engine import Alert, Engine
from minisiem.follow import Tail, follow
from minisiem.output import (
    write_alert_jsonl,
    write_alert_text,
    write_json,
    write_jsonl,
    write_rules,
    write_summary,
    write_text,
)
from minisiem.readers import Stats, guess_type, merge, open_log, parser_for
from minisiem.rules import SEVERITIES, RuleError, load_rules

EXIT_OK, EXIT_ALERTS, EXIT_USAGE, EXIT_INPUT = 0, 1, 2, 3

# Règles fournies, situées À CÔTÉ DU CODE : trouvées quel que soit le dossier courant
DEFAULT_RULES = Path(__file__).resolve().parent / "default_rules"

EXAMPLES = """\
exemples :
  mini-siem --year 2026 samples/auth.log samples/access.log
  mini-siem -o json -f alertes.json /var/log/auth.log
  mini-siem --follow /var/log/auth.log /var/log/nginx/access.log
  journalctl -u ssh -o short-iso | mini-siem --type ssh -

codes de sortie : 0 aucune alerte · 1 alerte(s) · 2 erreur d'arguments ou de règle
                  3 fichier illisible
⚠  N'analysez que vos propres journaux ou des journaux de test.
"""

_OFFSET = re.compile(r"^([+-])(\d{2}):?(\d{2})$")


def parse_tz(text: str) -> tzinfo:
    """Fuseau horaire : 'UTC', un décalage (+01:00, -0530) ou un nom IANA (Africa/Douala)."""
    if text.upper() in ("UTC", "Z"):
        return UTC
    m = _OFFSET.match(text)
    try:
        if m:
            sign = 1 if m[1] == "+" else -1
            return timezone(sign * timedelta(hours=int(m[2]), minutes=int(m[3])))
        return ZoneInfo(text)
    except (ValueError, ZoneInfoNotFoundError):
        raise argparse.ArgumentTypeError(
            f"fuseau horaire inconnu : {text!r} (ex. UTC, +01:00, Africa/Douala)"
        ) from None


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="mini-siem",
        description="Analyse des journaux SSH et web avec des règles de détection YAML.",
        epilog=EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("files", nargs="*", metavar="fichier", help="journal à analyser (- = stdin)")
    p.add_argument(
        "-r",
        "--rules",
        type=Path,
        default=DEFAULT_RULES,
        help="dossier des règles (défaut : règles fournies avec mini-siem)",
    )
    p.add_argument("--type", choices=["ssh", "web"], help="forcer le format (défaut : auto)")
    p.add_argument("--year", type=int, help="année des horodatages syslog sans année")
    p.add_argument(
        "--tz",
        type=parse_tz,
        help="fuseau des journaux syslog sans fuseau (défaut : celui de la machine) — "
        "ex. UTC, +01:00, Africa/Douala",
    )
    p.add_argument("-o", "--output", choices=["text", "json", "jsonl"], default="text")
    p.add_argument("-f", "--file", help="écrire le résultat dans ce fichier")
    p.add_argument(
        "--min-severity",
        choices=SEVERITIES,
        default="low",
        help="gravité minimale affichée (défaut : low)",
    )
    p.add_argument(
        "--follow",
        action="store_true",
        help="surveiller les journaux en continu et alerter au fil de l'eau (Ctrl+C pour arrêter)",
    )
    p.add_argument(
        "--from-start",
        action="store_true",
        help="avec --follow : lire d'abord le contenu existant des fichiers",
    )
    p.add_argument(
        "--list-rules",
        action="store_true",
        help="afficher les règles chargées et la couverture MITRE, puis quitter",
    )
    p.add_argument(
        "--check-rules",
        action="store_true",
        help="valider le dossier de règles (code 0 si valide, 2 sinon), puis quitter",
    )
    p.add_argument("--version", action="version", version=f"mini-siem {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    # Windows : éviter un plantage si la console ne sait pas afficher « → » ou « é »
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")

    parser = build_parser()
    args = parser.parse_args(argv)  # code 2 automatique si option invalide
    if not args.files and not (args.list_rules or args.check_rules):
        parser.error("au moins un fichier de log est requis")
    if args.follow and args.output == "json":
        parser.error("-o json produit un seul document à la fin : avec --follow, utilisez -o jsonl")
    if args.follow and "-" in args.files:
        parser.error("--follow ne s'applique qu'à des fichiers, pas à l'entrée standard")

    try:
        rules = load_rules(args.rules)
    except RuleError as e:
        print(f"erreur : {e}", file=sys.stderr)
        return EXIT_USAGE

    if args.check_rules:
        print(f"{len(rules)} règles valides dans {args.rules}")
        return EXIT_OK
    if args.list_rules:
        write_rules(sys.stdout, rules)
        return EXIT_OK

    minimum = SEVERITIES.index(args.min_severity)
    out = open(args.file, "w", encoding="utf-8") if args.file else sys.stdout
    try:
        run = _run_follow if args.follow else _run_batch
        alerts = run(args, rules, out, minimum)
        if alerts is None:  # fichier absent, illisible ou de format inconnu
            return EXIT_INPUT
    finally:
        if args.file:
            out.close()
            print(f"Résultats écrits dans {args.file}", file=sys.stderr)

    return EXIT_ALERTS if alerts else EXIT_OK


def _run_batch(args, rules, out, minimum) -> list[Alert] | None:
    """Analyse classique : lire les fichiers jusqu'au bout, puis écrire les alertes."""
    stats = Stats()
    try:
        streams = [
            open_log(f, kind=args.type, year=args.year, tz=args.tz, stats=stats) for f in args.files
        ]
    except OSError as e:  # fichier absent, illisible, dossier…
        print(f"erreur : {e.filename} : {e.strerror}", file=sys.stderr)
        return None
    except ValueError as e:  # format non reconnu
        print(f"erreur : {e}", file=sys.stderr)
        return None

    print(
        f"mini-siem {__version__} — {len(rules)} règles — {len(args.files)} fichier(s)",
        file=sys.stderr,
    )
    alerts = list(Engine(rules).run(merge(streams)))
    alerts = [a for a in alerts if SEVERITIES.index(a.severity) >= minimum]

    if args.output == "json":
        write_json(out, alerts, stats, __version__)
    elif args.output == "jsonl":
        write_jsonl(out, alerts)
    else:
        write_text(out, alerts, stats)
    return alerts


def _run_follow(args, rules, out, minimum) -> list[Alert] | None:
    """Temps réel : surveiller les fichiers et écrire chaque alerte dès qu'elle survient."""
    stats = Stats()
    sources = []
    try:
        for f in args.files:
            kind = args.type or guess_type(f)
            if kind is None:
                print(
                    f"erreur : {f} : format non reconnu (fichier vide ?) — précisez --type",
                    file=sys.stderr,
                )
                return None
            parse = parser_for(kind, args.year, args.tz)
            sources.append((Tail(f, from_start=args.from_start), parse))
    except OSError as e:
        print(f"erreur : {e.filename} : {e.strerror}", file=sys.stderr)
        return None

    alerts: list[Alert] = []
    write_one = write_alert_jsonl if args.output == "jsonl" else write_alert_text

    def on_alert(a: Alert) -> None:
        if SEVERITIES.index(a.severity) >= minimum:
            alerts.append(a)
            write_one(out, a)

    print(
        f"mini-siem {__version__} — {len(rules)} règles — surveillance de "
        f"{len(args.files)} fichier(s)… (Ctrl+C pour arrêter)",
        file=sys.stderr,
    )
    try:
        follow(sources, Engine(rules), on_alert, stats)
    except KeyboardInterrupt:
        pass  # Ctrl+C : arrêt normal du mode surveillance
    print(file=sys.stderr)
    write_summary(sys.stderr, alerts, stats)
    return alerts
