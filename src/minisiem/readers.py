"""Lecture des fichiers de logs : détection du type, analyse ligne par ligne, fusion."""

import heapq
import itertools
import sys
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from datetime import tzinfo
from functools import partial
from typing import TextIO

from minisiem.event import Event
from minisiem.parsers import ssh, web

_PEEK = 50  # nombre de lignes lues pour deviner le type

Parser = Callable[[str], Event | None]


@dataclass
class Stats:
    """Compteurs partagés par tous les fichiers lus (pour le résumé, EF-11)."""

    lines_read: int = 0
    lines_parsed: int = 0
    lines_skipped: int = 0


def detect_type(lines: Iterable[str]) -> str | None:
    """Devine le format d'après les premières lignes : "ssh", "web" ou None."""
    for line in lines:
        if web.looks_like(line):
            return "web"
        if ssh.looks_like(line):
            return "ssh"
    return None


def guess_type(path: str) -> str | None:
    """Devine le format d'un fichier d'après ses premières lignes (None si vide ou inconnu)."""
    with open(path, encoding="utf-8", errors="replace") as f:
        return detect_type(itertools.islice(f, _PEEK))


def parser_for(kind: str | None, year: int | None = None, tz: tzinfo | None = None) -> Parser:
    """Fonction d'analyse correspondant à un type de journal."""
    if kind == "ssh":
        return partial(ssh.parse_line, year=year, tz=tz)
    if kind == "web":
        return web.parse_line
    raise ValueError("format de log non reconnu (précisez --type ssh ou web)")


def open_log(
    path: str,
    kind: str | None = None,
    year: int | None = None,
    tz: tzinfo | None = None,
    stats: Stats | None = None,
) -> Iterator[Event]:
    """Ouvre un journal ("-" = entrée standard) et renvoie ses événements un par un.

    L'ouverture et la détection du type se font TOUT DE SUITE : une erreur
    (fichier absent, format inconnu) est signalée avant le début de l'analyse.
    """
    stats = stats if stats is not None else Stats()
    f: TextIO = sys.stdin if path == "-" else open(path, encoding="utf-8", errors="replace")

    head = list(itertools.islice(f, _PEEK))  # on lit 50 lignes d'avance…
    try:
        parse = parser_for(kind or detect_type(head), year, tz)
    except ValueError as e:
        if f is not sys.stdin:
            f.close()
        raise ValueError(f"{path} : {e}") from None

    def events() -> Iterator[Event]:
        try:
            for line in itertools.chain(head, f):  # …puis on les remet devant le reste
                stats.lines_read += 1
                ev = parse(line)
                if ev is None:
                    stats.lines_skipped += 1
                    continue
                stats.lines_parsed += 1
                yield ev
        finally:
            if f is not sys.stdin:
                f.close()

    return events()


def merge(streams: Iterable[Iterator[Event]]) -> Iterator[Event]:
    """Fusionne plusieurs flux déjà triés en un seul flux chronologique."""
    return heapq.merge(*streams, key=lambda e: e.timestamp)
