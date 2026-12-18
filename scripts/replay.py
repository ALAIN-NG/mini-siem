"""Rejoue un journal « en temps réel » dans un autre fichier, pour démontrer --follow.

Les lignes sont recopiées une à une en respectant les écarts de temps du journal
d'origine, accélérés (--speed). Les longs silences sont raccourcis (--max-pause).

Démonstration (deux terminaux) :
  terminal 1 :  touch /tmp/live.log && mini-siem --follow --type ssh /tmp/live.log
  terminal 2 :  python scripts/replay.py samples/auth.log /tmp/live.log --speed 600
"""

import argparse
import sys
import time
from pathlib import Path

from minisiem.readers import guess_type, parser_for


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(description="Rejoue un journal en temps réel.")
    p.add_argument("source", type=Path, help="journal à rejouer")
    p.add_argument("dest", type=Path, help="fichier dans lequel écrire (créé si besoin)")
    p.add_argument("--speed", type=float, default=600, help="accélération (défaut : ×600)")
    p.add_argument(
        "--max-pause",
        type=float,
        default=2.0,
        help="pause réelle maximale entre deux lignes, en secondes (défaut : 2)",
    )
    p.add_argument("--year", type=int, default=None, help="année des journaux syslog")
    args = p.parse_args(argv)

    parse = parser_for(guess_type(str(args.source)), year=args.year)
    lines = args.source.read_text(encoding="utf-8").splitlines(keepends=True)
    previous = None

    with args.dest.open("a", encoding="utf-8") as out:
        for n, line in enumerate(lines, 1):
            ev = parse(line)
            if ev is not None:
                if previous is not None:
                    gap = (ev.timestamp - previous).total_seconds() / args.speed
                    if gap > 0:
                        time.sleep(min(gap, args.max_pause))
                previous = ev.timestamp
                print(
                    f"\r[{ev.timestamp:%H:%M:%S}] ligne {n}/{len(lines)}", end="", file=sys.stderr
                )
            out.write(line)
            out.flush()  # le lecteur (--follow) doit voir la ligne tout de suite
    print(file=sys.stderr)


if __name__ == "__main__":
    main()
