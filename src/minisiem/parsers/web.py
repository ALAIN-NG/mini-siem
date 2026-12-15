"""Parser des journaux d'accès Apache/Nginx au format combined."""

import re
from datetime import datetime

from minisiem.event import Event

_COMBINED = re.compile(
    r"^(?P<ip>[0-9a-fA-F:.]+) \S+ \S+ \[(?P<ts>[^\]]+)\] "
    r'"(?P<req>[^"]*)" (?P<status>\d{3}) (?:\d+|-) "[^"]*" "(?P<ua>[^"]*)"'
)


def looks_like(line: str) -> bool:
    """Vrai si la ligne a la forme d'un log web combined (pour la détection du type)."""
    return _COMBINED.match(line) is not None


def parse_line(line: str) -> Event | None:
    """Transforme une ligne combined en Event, ou None si elle n'est pas reconnue."""
    line = line.rstrip("\r\n")
    m = _COMBINED.match(line)
    if not m:
        return None
    try:
        ts = datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S %z")
    except ValueError:
        return None

    # Requête normale : "GET /chemin HTTP/1.1". Requête de scanner : n'importe quoi.
    parts = m["req"].split()
    method, path = (parts[0], parts[1]) if len(parts) >= 2 else (None, None)

    return Event(
        timestamp=ts,
        source="web",
        host="",  # le format combined n'indique pas le nom du serveur
        action="http_request",
        src_ip=m["ip"],
        status=int(m["status"]),
        method=method,
        path=path,
        user_agent=m["ua"],
        raw=line,
    )
