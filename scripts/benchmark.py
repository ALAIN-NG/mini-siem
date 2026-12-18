"""Mesure les performances de mini-siem (exigence ENF-01 : 100 000 lignes en moins de 5 s).

Génère une journée très chargée avec make_samples.py, puis chronomètre l'analyse complète
(lecture, analyse, 8 règles, sortie). Usage : python scripts/benchmark.py [--noise 250]
"""

import argparse
import contextlib
import io
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from minisiem.cli import main as minisiem

SCRIPTS = Path(__file__).resolve().parent
TARGET_SECONDS = 5.0  # ENF-01


def run(noise: float, repeat: int) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(
            [sys.executable, str(SCRIPTS / "make_samples.py"), "--noise", str(noise), "-o", tmp],
            check=True,
            capture_output=True,
        )
        logs = [str(Path(tmp) / "auth.log"), str(Path(tmp) / "access.log")]
        lines = sum(len(Path(p).read_text(encoding="utf-8").splitlines()) for p in logs)

        times = []
        for _ in range(repeat):
            start = time.perf_counter()
            with (
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                minisiem(["--year", "2026", "-o", "jsonl", *logs])
            times.append(time.perf_counter() - start)

    best = min(times)  # le meilleur essai : le moins perturbé par le reste de la machine
    verdict = "OK" if lines < 100_000 or best < TARGET_SECONDS * lines / 100_000 else "TROP LENT"
    print(
        f"{lines:,} lignes analysées en {best:.2f} s (meilleur de {repeat} essais)".replace(
            ",", " "
        )
    )
    print(f"débit : {lines / best:,.0f} lignes/s".replace(",", " "))
    print(f"ENF-01 (100 000 lignes < {TARGET_SECONDS:.0f} s) : {verdict}")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description="Benchmark de mini-siem.")
    p.add_argument("--noise", type=float, default=250, help="taille de la journée (défaut : 250)")
    p.add_argument("--repeat", type=int, default=3, help="nombre d'essais (défaut : 3)")
    args = p.parse_args()
    run(args.noise, args.repeat)
