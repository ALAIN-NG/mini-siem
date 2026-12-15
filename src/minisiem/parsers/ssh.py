"""Parser des journaux SSH (auth.log), formats classique et ISO 8601."""

import re
from datetime import datetime, tzinfo

from minisiem.event import Event

# En-tête : horodatage, machine, processus sshd (ou sshd-session depuis OpenSSH 9.8)
_PROC = r"sshd(?:-session)?\[\d+\]: "
_CLASSIC = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2} [ \d]\d \d{2}:\d{2}:\d{2}) (?P<host>\S+) " + _PROC + r"(?P<msg>.*)$"
)
_ISO = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})) "
    r"(?P<host>\S+) " + _PROC + r"(?P<msg>.*)$"
)

# Messages reconnus → action normalisée
_IP = r"(?P<ip>[0-9a-fA-F:.]+)"
_MESSAGES = [
    (
        re.compile(
            r"^Failed (?P<method>password|publickey) for (?:invalid user )?(?P<user>\S+) "
            r"from " + _IP + r" port \d+"
        ),
        "auth_failure",
    ),
    (re.compile(r"^Invalid user (?P<user>\S+) from " + _IP + r" port \d+"), "invalid_user"),
    (
        re.compile(r"^Accepted (?P<method>\w+) for (?P<user>\S+) from " + _IP + r" port \d+"),
        "auth_success",
    ),
]


def _local_tz() -> tzinfo:
    """Fuseau horaire de la machine (ex. +01:00 à Yaoundé)."""
    return datetime.now().astimezone().tzinfo  # type: ignore[return-value]


def parse_line(line: str, year: int | None = None, tz: tzinfo | None = None) -> Event | None:
    """Transforme une ligne d'auth.log en Event, ou renvoie None si elle n'est pas reconnue.

    year et tz servent au format classique, qui n'a ni année ni fuseau horaire.
    """
    line = line.rstrip("\r\n")

    # 1. En-tête : quel format d'horodatage ?
    m = _ISO.match(line)
    try:
        if m:
            ts = datetime.fromisoformat(m["ts"])
        else:
            m = _CLASSIC.match(line)
            if not m:
                return None
            y = year or datetime.now().year
            ts = datetime.strptime(f"{y} {m['ts']}", "%Y %b %d %H:%M:%S")
            ts = ts.replace(tzinfo=tz or _local_tz())
    except ValueError:  # date impossible (ex. Feb 30) : ligne ignorée, pas de plantage
        return None

    # 2. Message : lequel des motifs connus ?
    for regex, action in _MESSAGES:
        mm = regex.match(m["msg"])
        if mm:
            return Event(
                timestamp=ts,
                source="ssh",
                host=m["host"],
                action=action,
                src_ip=mm["ip"],
                user=mm["user"],
                raw=line,
            )
    return None  # ligne sshd d'un autre type (ex. "Connection closed") : ignorée


_SYSLOG = re.compile(
    r"^(?:[A-Z][a-z]{2} [ \d]\d \d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\S*) "
    r"\S+ [^:\s]+: "
)


def looks_like(line: str) -> bool:
    """Vrai si la ligne a la forme d'une ligne syslog (auth.log)."""
    return _SYSLOG.match(line) is not None
