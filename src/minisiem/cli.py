"""Commande mini-siem : options, orchestration, codes de sortie."""

import argparse
import re
import sys
from datetime import UTC, timedelta, timezone, tzinfo
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from minisiem import __version__
from minisiem.engine import Engine
from minisiem.output import write_json, write_rules, write_text
from minisiem.readers import Stats, merge, open_log
from minisiem.rules import SEVERITIES, RuleError, load_rules

EXIT_OK, EXIT_ALERTS, EXIT_USAGE, EXIT_INPUT = 0, 1, 2, 3

# Règles fournies, situées À CÔTÉ DU CODE : trouvées quel que soit le dossier courant
DEFAULT_RULES = Path(__file__).resolve().parent / "default_rules"

EXAMPLES = """\
exemples :
  mini-siem --year 2026 samples/auth.log samples/access.log
  mini-siem -o json -f alertes.json /var/log/auth.log
  journalctl -u ssh -o short-iso | mini-siem --type ssh -

codes de sortie : 0 aucune alerte · 1 alerte(s) · 
2 erreur d'arguments ou de règle · 3 fichier illisible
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
    p.add_argument("-o", "--output", choices=["text", "json"], default="text")
    p.add_argument("-f", "--file", help="écrire le résultat dans ce fichier")
    p.add_argument(
        "--min-severity",
        choices=SEVERITIES,
        default="low",
        help="gravité minimale affichée (défaut : low)",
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

    stats = Stats()
    try:
        streams = [
            open_log(f, kind=args.type, year=args.year, tz=args.tz, stats=stats) for f in args.files
        ]
    except OSError as e:  # fichier absent, illisible, dossier…
        print(f"erreur : {e.filename} : {e.strerror}", file=sys.stderr)
        return EXIT_INPUT
    except ValueError as e:  # format non reconnu
        print(f"erreur : {e}", file=sys.stderr)
        return EXIT_INPUT

    print(
        f"mini-siem {__version__} — {len(rules)} règles — {len(args.files)} fichier(s)",
        file=sys.stderr,
    )

    alerts = list(Engine(rules).run(merge(streams)))
    minimum = SEVERITIES.index(args.min_severity)
    alerts = [a for a in alerts if SEVERITIES.index(a.severity) >= minimum]

    out = open(args.file, "w", encoding="utf-8") if args.file else sys.stdout
    try:
        if args.output == "json":
            write_json(out, alerts, stats, __version__)
        else:
            write_text(out, alerts, stats)
    finally:
        if args.file:
            out.close()
            print(f"Résultats écrits dans {args.file}", file=sys.stderr)

    return EXIT_ALERTS if alerts else EXIT_OK
