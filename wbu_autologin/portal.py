"""Adapter-bound WBU portal access. Each attempt has its own pinned IP and session."""

from __future__ import annotations

from collections.abc import Callable
import http.client
from http.cookies import CookieError, SimpleCookie
from ipaddress import IPv4Address, IPv4Network
import json
import math
import time
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit

from . import AdapterInfo, AppConfig, LoginOutcome, LoginResult, ProbeResult
from .net_win import BoundHTTPConnection, resolve_a

__all__ = ["PortalClient"]

_PRIVATE = tuple(map(IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
_PARAMS = {"switchip", "wlanuserip", "ip", "mac", "nasId"}
_REDIRECTS = {301, 302, 303, 307, 308}
_MAX_BODY = 256 * 1024
_NETWORK_ERRORS = (OSError, http.client.HTTPException, ValueError, OverflowError)


class _NotPortal(Exception):
    """Unrecognized origin, entry flow, or session response."""


def _params(query: str) -> dict[str, str]:
    return {
        k: v for k, v in parse_qsl(query, max_num_fields=64)
        if k in _PARAMS and v and len(v) <= 256
    }


def _private_gateway(url: str) -> bool:
    """An HTTP BRAS redirect is a source of parameters only, never a request target."""
    parsed = urlsplit(url)
    if parsed.scheme != "http" or parsed.username is not None or not parsed.hostname:
        return False
    try:
        ip = IPv4Address(parsed.hostname)
    except ValueError:
        return False
    return any(ip in network for network in _PRIVATE)


def _form(fields: dict[str, str]) -> str:
    return urlencode({k: v for k, v in fields.items() if v})


def _code(data: dict) -> str:
    return str(data.get("code", ""))


def _failure(data: dict, *, submitted: bool = False) -> LoginResult | None:
    """Use fixed messages only. Server errors can echo credentials or session data."""
    if data.get("isChangePwd") in (1, "1"):
        return LoginResult(LoginOutcome.BLOCKED, "Portal requires a password change.")
    if _code(data) == "2":
        return LoginResult(LoginOutcome.BLOCKED, "Captcha required. Sign in manually.")
    if _code(data) != "1":
        return None
    if data.get("userStatus") == "found_proxy":
        try:
            seconds = float(data.get("remainTime", 1)) * 60
        except (TypeError, ValueError, OverflowError):
            seconds = 60
        return LoginResult(
            LoginOutcome.COOLDOWN, "Portal proxy restriction. Waiting for expiry.",
            max(60.0, seconds) if math.isfinite(seconds) else 60.0,
        )
    if data.get("authCode") == "E20006":
        return LoginResult(LoginOutcome.COOLDOWN, "E20006: device limit reached.", 300)
    message = " ".join(str(data.get(k, "")) for k in ("msg", "message", "authMsg", "error")).lower()
    if any(word in message for word in ("密码", "口令", "账号不存在", "用户不存在", "password",
                                        "invalid account", "invalid credential", "unknown user")):
        return LoginResult(LoginOutcome.BLOCKED, "Check account, password and password complexity.")
    if submitted:
        # Avoid accumulating failed credential attempts toward the portal captcha limit.
        if any(word in message for word in ("超时", "繁忙", "稍后", "timeout", "busy", "try again")):
            return LoginResult(LoginOutcome.RETRY, "Portal temporarily unavailable.")
        return LoginResult(LoginOutcome.BLOCKED, "Authentication rejected. Check account and password.")
    return None


def _sanitize(value: object) -> object:
    if isinstance(value, dict):
        return {
            k: _sanitize(v) for k, v in value.items()
            if not any(s in k.lower() for s in
                       ("token", "cookie", "session", "csrf", "password", "passwd", "pwd", "yudear", "secret"))
        }
    if isinstance(value, list):
        return [_sanitize(item) for item in value]
    return value


class PortalClient:
    def __init__(
        self,
        config: AppConfig,
        adapter: AdapterInfo,
        *,
        portal_port: int = 80,
        probe_host: str = "connect.rom.miui.com",
        probe_path: str = "/generate_204",
        probe_port: int = 80,
        connection_factory: Callable[..., http.client.HTTPConnection] = BoundHTTPConnection,
        resolver: Callable[..., tuple[str, ...]] = resolve_a,
    ) -> None:
        self.config = config
        self.adapter = adapter
        self._port = portal_port
        self._probe_host = probe_host
        self._probe_path = probe_path
        self._probe_port = probe_port
        self._connect = connection_factory
        self._resolve = resolver
        self._stuck = 0

    def resolve_portal_ip(self) -> str | None:
        """Return an RFC1918 A record. DNS transport failures propagate for retry."""
        host = self.config.portal_host
        if not host or any(c in host for c in "/\\:@?# \t\r\n"):
            return None
        # resolve_a short-circuits IP literals. Require actual DNS on physical NICs.
        testing = self._resolve is not resolve_a or IPv4Address(self.adapter.local_ip).is_loopback
        if not testing and all(c in "0123456789." for c in host):
            return None
        for address in self._resolve(host, self.adapter, timeout=self.config.timeout_s):
            try:
                ip = IPv4Address(address)
            except ValueError:
                continue
            if any(ip in network for network in _PRIVATE) or (testing and ip.is_loopback):
                return str(ip)
        return None

    def _request(
        self, host: str, ip: str, port: int, path: str, *,
        headers: dict[str, str] | None = None, form: dict[str, str] | None = None,
        read_json: bool = False,
    ) -> tuple[int, http.client.HTTPMessage, bytes]:
        # The transport never follows redirects. A credentialed POST is never replayed.
        outgoing = {"Host": host if port == 80 else f"{host}:{port}", **(headers or {})}
        body = None
        if form is not None:
            outgoing["Content-Type"] = "application/x-www-form-urlencoded"
            body = _form(form).encode("ascii")
        conn = self._connect(host, ip, self.adapter, port=port, timeout=self.config.timeout_s)
        try:
            conn.request("GET" if form is None else "POST", path, body=body, headers=outgoing)
            with conn.getresponse() as response:
                if response.status >= 500 or response.status in (408, 429):
                    raise OSError("Temporary HTTP failure")
                payload = response.read(_MAX_BODY + 1) if read_json and response.status == 200 else b""
                if len(payload) > _MAX_BODY:
                    raise _NotPortal
                return response.status, response.headers, payload
        finally:
            conn.close()

    def _is_origin(self, url: str) -> bool:
        parsed = urlsplit(url)
        return (
            parsed.scheme == "http" and parsed.username is None
            and parsed.hostname == self.config.portal_host.lower()
            and (parsed.port if parsed.port is not None else 80) == self._port
        )

    def probe(self) -> ProbeResult:
        """Probe without portal headers. A transport error leaves connectivity unknown."""
        try:
            ips = self._resolve(self._probe_host, self.adapter, timeout=self.config.timeout_s)
            if not ips:
                return ProbeResult(None)
            status, headers, _ = self._request(
                self._probe_host, str(IPv4Address(ips[0])), self._probe_port, self._probe_path,
            )
            if status == 204:
                self._stuck = 0
                return ProbeResult(True)
            if status in _REDIRECTS:
                location = headers.get("Location", "")
                if self._is_origin(location) or _private_gateway(location):
                    return ProbeResult(False, _params(urlsplit(location).query))
            return ProbeResult(False)
        except _NETWORK_ERRORS:
            return ProbeResult(None)

    def _entry(self, ip: str) -> dict[str, str]:
        host = self.config.portal_host
        path = "/api/r/default"
        params: dict[str, str] = {}
        for _ in range(5):
            status, headers, _ = self._request(host, ip, self._port, path)
            if status == 200:
                return params
            if status not in _REDIRECTS or not headers.get("Location"):
                raise _NotPortal
            target = urljoin(f"http://{host}:{self._port}{path}", headers["Location"])
            if not self._is_origin(target):
                raise _NotPortal
            parsed = urlsplit(target)
            params.update(_params(parsed.query))
            if parsed.path.startswith("/tpl/") and parsed.path.endswith("/login.html"):
                return params
            if not parsed.path.startswith("/api/r/"):
                raise _NotPortal
            path = parsed.path + ("?" + parsed.query if parsed.query else "")
        raise _NotPortal

    def _api(
        self, ip: str, path: str, headers: dict[str, str], form: dict[str, str] | None = None,
    ) -> dict:
        status, response_headers, payload = self._request(
            self.config.portal_host, ip, self._port, "/api/" + path,
            headers=headers, form=form, read_json=True,
        )
        if status != 200:
            raise _NotPortal
        try:
            data = json.loads(payload)
        except (ValueError, RecursionError) as exc:
            raise _NotPortal from exc
        if not isinstance(data, dict):
            raise _NotPortal
        # Only the WBU session cookie is retained, for this attempt and this IP.
        for raw in response_headers.get_all("Set-Cookie", []):
            cookies = SimpleCookie()
            try:
                cookies.load(raw)
            except CookieError:
                continue
            if "yudear" in cookies and cookies["yudear"].value:
                headers["Cookie"] = "yudear=" + cookies["yudear"].coded_value
        return data

    def _status(self, captive: dict[str, str]) -> tuple[str, dict[str, str], dict[str, str], dict]:
        ip = self.resolve_portal_ip()
        if ip is None:
            raise _NotPortal
        params = self._entry(ip)
        params.update({k: v for k, v in captive.items() if k in _PARAMS and v})
        fields = {
            "switchip": params.get("switchip", ""),
            "nasId": params.get("nasId", ""),
            "userIpv4": params.get("wlanuserip") or params.get("ip") or self.adapter.local_ip,
            "userMac": params.get("mac") or self.adapter.mac,
        }
        headers: dict[str, str] = {}
        token = self._api(ip, "csrf-token", headers).get("csrf_token")
        if not isinstance(token, str) or not token.strip() or not token.isprintable() or "Cookie" not in headers:
            raise _NotPortal
        headers["X-CSRF-Token"] = token
        status = self._api(ip, "account/status?" + _form({**params, **fields}), headers)
        if "code" not in status:
            raise _NotPortal
        return ip, headers, fields, status

    def fetch_status_summary(self) -> dict[str, object] | None:
        """GET-only diagnostics, usable without configured account credentials."""
        try:
            _, _, _, status = self._status({})
            keys = ("code", "enableDial", "isp", "dialCode", "dialMsg", "online")
            return {key: _sanitize(status[key]) for key in keys if key in status}
        except (_NotPortal, *_NETWORK_ERRORS):
            return None

    def _authenticated(
        self, ip: str, headers: dict[str, str], fields: dict[str, str], status: dict,
        probe: ProbeResult,
    ) -> LoginResult:
        dial = str(status.get("dialCode") or "").strip()
        enabled = status.get("enableDial") is True
        # Count only consecutive negative probes. Timeouts alone cannot prove a stuck dial.
        stuck = enabled and not dial and probe.online is False
        self._stuck = self._stuck + 1 if stuck else 0
        failed = bool(dial) and dial != "ok:dialup"
        if not enabled or probe.online is True or not (failed or self._stuck >= 3):
            return LoginResult(LoginOutcome.RETRY, "Authenticated. Awaiting external connectivity.")
        self._stuck = 0
        result = self._api(ip, "account/redial", headers, fields)
        if failure := _failure(result):
            return failure
        if _code(result) == "0":
            return LoginResult(LoginOutcome.REDIALED, "Portal accepted redial.")
        return LoginResult(LoginOutcome.RETRY, "Redial failed.")

    def ensure_online(self) -> LoginResult:
        """Perform one check. Keep this client across polls for stuck-dial detection."""
        probe = self.probe()
        if probe.online is True:
            self._stuck = 0
            return LoginResult(LoginOutcome.ONLINE)
        try:
            ip, headers, fields, status = self._status(probe.params)
            # WBU status codes describe session presence, not authentication errors.
            if _code(status) == "0":
                return self._authenticated(ip, headers, fields, status, probe)
            self._stuck = 0
            if not self.config.username or not self.config.password:
                return LoginResult(LoginOutcome.BLOCKED, "Missing account credentials.")
            form = {
                **fields, "username": self.config.username, "password": self.config.password,
                "isp": self.config.isp or "local", "timeLimit": self.config.time_limit,
            }
            for endpoint in ("check", "login"):
                result = self._api(ip, "account/" + endpoint, headers, form)
                if failure := _failure(result, submitted=True):
                    return failure
                if _code(result) != "0":
                    return LoginResult(LoginOutcome.RETRY, "Unexpected authentication response.")
            if self.probe().online is True:
                return LoginResult(LoginOutcome.LOGGED_IN, "Connectivity verified.")
            if result.get("enableDial", status.get("enableDial")) is True:
                time.sleep(0.5)
                if self.probe().online is True:
                    return LoginResult(LoginOutcome.LOGGED_IN, "Connectivity verified.")
            return LoginResult(LoginOutcome.RETRY, "Login accepted. Awaiting connectivity.")
        except _NotPortal:
            self._stuck = 0
            return LoginResult(LoginOutcome.OFF_CAMPUS, "WBU portal not recognized.")
        except _NETWORK_ERRORS:
            self._stuck = 0
            return LoginResult(LoginOutcome.RETRY, "Portal network error.")
