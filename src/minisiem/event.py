"""Événement normalisé : la forme commune de toutes les lignes de log."""

from dataclasses import dataclass
from datetime import datetime


@dataclass(frozen=True)
class Event:
    timestamp: datetime  # toujours avec fuseau horaire
    source: str  # "ssh" | "web"
    host: str  # machine qui a écrit le log
    action: str  # auth_failure, auth_success, invalid_user, http_request
    src_ip: str | None = None
    user: str | None = None
    status: int | None = None  # code HTTP
    method: str | None = None
    path: str | None = None
    user_agent: str | None = None
    raw: str = ""  # ligne d'origine, pour l'enquête
