"""Wuhan Business University (WBU) campus network auto-login package."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum

__all__ = [
    "AdapterInfo",
    "AppConfig",
    "LoginOutcome",
    "LoginResult",
    "ProbeResult",
]


@dataclass(frozen=True, slots=True)
class AdapterInfo:
    """Active physical IPv4 network adapter used for campus portal communication."""

    if_index: int
    local_ip: str
    dns_servers: tuple[str, ...]
    mac: str = ""
    name: str = ""


@dataclass(frozen=True, slots=True)
class AppConfig:
    """User configuration for WBU campus network auto-login."""

    username: str
    password: str = field(repr=False)
    isp: str = "local"
    time_limit: str = ""
    timeout_s: float = 3.0
    portal_host: str = "sw.wbu.edu.cn"
    poll_interval_s: float = 5.0
    auto_connect_wifi: bool = True
    wifi_ssid_prefixes: tuple[str, ...] = ("whsxy",)


class LoginOutcome(StrEnum):
    """Structured result category returned by PortalClient.ensure_online()."""

    ONLINE = "online"
    LOGGED_IN = "logged_in"
    REDIALED = "redialed"
    OFF_CAMPUS = "off_campus"
    RETRY = "retry"
    COOLDOWN = "cooldown"
    BLOCKED = "blocked"


@dataclass(frozen=True, slots=True)
class LoginResult:
    """Outcome of a single connectivity check / login attempt."""

    outcome: LoginOutcome
    message: str = ""
    retry_after: float = 0.0


@dataclass(frozen=True, slots=True)
class ProbeResult:
    """Result of an external captive-portal connectivity probe."""

    online: bool | None
    params: dict[str, str] = field(default_factory=dict)
