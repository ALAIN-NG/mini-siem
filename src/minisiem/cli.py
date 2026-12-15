"""Point d'entrée de la commande mini-siem."""

from minisiem import __version__


def main() -> int:
    print(f"mini-siem {__version__}")
    return 0
