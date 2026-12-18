"""Mode temps réel : surveiller des journaux comme `tail -f` et alerter au fil de l'eau."""

import os
import time
from collections.abc import Callable

from minisiem.engine import Alert, Engine
from minisiem.readers import Parser, Stats


class Tail:
    """Lit les lignes ajoutées à un fichier, en suivant les rotations et les remises à zéro."""

    def __init__(self, path: str, from_start: bool = False) -> None:
        self.path = path
        self._partial = b""  # début d'une ligne pas encore terminée par \n
        self._open(at_end=not from_start)

    def _open(self, at_end: bool) -> None:
        # Mode binaire : positions d'octets fiables (seek/tell) et lignes incomplètes gérées
        self._f = open(self.path, "rb")
        self._inode = os.fstat(self._f.fileno()).st_ino
        if at_end:
            self._f.seek(0, os.SEEK_END)

    def read_new_lines(self) -> list[str]:
        """Renvoie les lignes complètes ajoutées depuis le dernier appel."""
        lines = self._drain()
        self._check_rotation()
        return lines

    def _drain(self) -> list[str]:
        lines = []
        while chunk := self._f.readline():
            if not chunk.endswith(b"\n"):  # ligne en cours d'écriture : on attend la suite
                self._partial += chunk
                break
            raw = (self._partial + chunk).rstrip(b"\r\n")  # \n (Linux) ou \r\n (Windows)
            lines.append(raw.decode("utf-8", errors="replace") + "\n")
            self._partial = b""
        return lines

    def _check_rotation(self) -> None:
        try:
            st = os.stat(self.path)
        except FileNotFoundError:  # renommé, le nouveau fichier n'existe pas encore
            return
        if st.st_ino != self._inode:  # logrotate : un NOUVEAU fichier porte ce nom
            self._f.close()
            self._partial = b""
            self._open(at_end=False)  # le nouveau fichier se lit depuis le début
        elif st.st_size < self._f.tell():  # fichier vidé (truncate)
            self._f.seek(0)
            self._partial = b""

    def close(self) -> None:
        self._f.close()


def follow(
    sources: list[tuple[Tail, Parser]],
    engine: Engine,
    on_alert: Callable[[Alert], None],
    stats: Stats,
    should_stop: Callable[[], bool] = lambda: False,
    poll: float = 0.5,
    sleep: Callable[[float], None] = time.sleep,
) -> None:
    """Boucle de surveillance : lit, analyse, alerte ; dort quand rien n'arrive.

    should_stop et sleep sont des paramètres pour que les tests contrôlent la boucle.
    """
    try:
        while not should_stop():
            got_something = False
            for tail, parse in sources:
                for line in tail.read_new_lines():
                    got_something = True
                    stats.lines_read += 1
                    ev = parse(line)
                    if ev is None:
                        stats.lines_skipped += 1
                        continue
                    stats.lines_parsed += 1
                    for alert in engine.process(ev):
                        on_alert(alert)
            if not got_something:
                sleep(poll)
    finally:
        for tail, _ in sources:
            tail.close()
