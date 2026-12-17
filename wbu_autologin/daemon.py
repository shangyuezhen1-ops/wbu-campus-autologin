"""Single-instance Windows reconnect loop for the current interactive session."""

from __future__ import annotations

from collections.abc import Callable
from contextlib import ExitStack
import ctypes
from ctypes import wintypes
import logging
import math
import os
from pathlib import Path
import time

from . import AdapterInfo, AppConfig, LoginOutcome, LoginResult
from .config_store import config_mtime_ns, get_logger, load_config
from .net_win import ensure_wifi_autoconnect, get_adapters, watch_network
from .portal import PortalClient

__all__ = ["MUTEX_NAME", "STOP_EVENT_NAME", "is_daemon_running", "request_stop", "run_daemon"]

MUTEX_NAME = "Local\\WbuCampusAutoLoginDaemonMutex"
STOP_EVENT_NAME = "Local\\WbuCampusAutoLoginDaemonStop"

_ERROR_ALREADY_EXISTS = 183
_SYNCHRONIZE = 0x00100000
_EVENT_MODIFY_STATE = 0x0002
_STOP, _NETWORK, _TIMEOUT = 0, 1, 258
_BACKOFF = (1, 2, 4, 8, 15, 30, 60)
_DEBOUNCE = 0.3
_SUCCESS = (LoginOutcome.ONLINE, LoginOutcome.LOGGED_IN, LoginOutcome.REDIALED)


def _kernel32():
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    handle, boolean, dword = wintypes.HANDLE, wintypes.BOOL, wintypes.DWORD
    name = wintypes.LPCWSTR
    for fn, args, result in (
        (kernel.CreateMutexW, [ctypes.c_void_p, boolean, name], handle),
        (kernel.CreateEventW, [ctypes.c_void_p, boolean, boolean, name], handle),
        (kernel.OpenMutexW, [dword, boolean, name], handle),
        (kernel.OpenEventW, [dword, boolean, name], handle),
        (kernel.SetEvent, [handle], boolean),
        (kernel.ResetEvent, [handle], boolean),
        (kernel.CloseHandle, [handle], boolean),
        (kernel.WaitForMultipleObjects, [dword, ctypes.POINTER(handle), boolean, dword], dword),
    ):
        fn.argtypes = args
        fn.restype = result
    return kernel


def is_daemon_running() -> bool:
    if os.name != "nt":
        return False
    kernel = _kernel32()
    handle = kernel.OpenMutexW(_SYNCHRONIZE, False, MUTEX_NAME)
    if not handle:
        return False
    kernel.CloseHandle(handle)
    return True


def request_stop() -> bool:
    """Signal the existing daemon without creating a new named object."""
    if os.name != "nt":
        return False
    kernel = _kernel32()
    event = kernel.OpenEventW(_EVENT_MODIFY_STATE, False, STOP_EVENT_NAME)
    if not event:
        return False
    try:
        return bool(kernel.SetEvent(event))
    finally:
        kernel.CloseHandle(event)


def _check_network(config: AppConfig, clients: dict[AdapterInfo, PortalClient]) -> LoginResult:
    """Keep dial history per NIC. An unrelated online NIC must not mask campus Wi-Fi."""
    adapters = get_adapters()
    for old in clients.keys() - set(adapters):
        del clients[old]
    if not adapters:
        return LoginResult(LoginOutcome.RETRY, "No active physical adapter.")
    dns_error = False
    for adapter in adapters:
        if adapter not in clients:
            clients[adapter] = PortalClient(config, adapter)
        client = clients[adapter]
        try:
            if client.resolve_portal_ip() is None:
                del clients[adapter]
                continue
        except (OSError, ValueError):
            del clients[adapter]
            dns_error = True
            continue
        result = client.ensure_online()
        if result.outcome != LoginOutcome.OFF_CAMPUS:
            return result
    if dns_error:
        return LoginResult(LoginOutcome.RETRY, "Campus DNS unavailable.")
    return LoginResult(LoginOutcome.OFF_CAMPUS, "No WBU network detected.")


def _run_loop(
    config_path: Path | None, wait: Callable[[float], int], logger: logging.Logger,
) -> None:
    """Wait on stop and network events, sampling the config timestamp at least once a second."""
    clients: dict[AdapterInfo, PortalClient] = {}
    config: AppConfig | None = None
    previous_mtime: int | None = None
    previous_result: LoginResult | None = None
    retry = 0
    cooldown_until = 0.0
    deadline = math.inf
    first = True

    while True:
        mtime = config_mtime_ns(config_path)
        if first or mtime != previous_mtime:
            first = False
            previous_mtime = mtime
            clients.clear()
            config = None
            deadline = math.inf
            try:
                candidate = load_config(config_path)
                if not all(math.isfinite(v) and v > 0 for v in (candidate.timeout_s, candidate.poll_interval_s)):
                    raise ValueError("Invalid timing settings")
            except (OSError, ValueError, OverflowError):
                logger.warning("Configuration unavailable or invalid. Waiting for a file change.")
            else:
                config = candidate
                retry = 0
                cooldown_until = 0.0
                previous_result = None
                deadline = time.monotonic() + _DEBOUNCE
                logger.info("Configuration loaded.")
                if config.auto_connect_wifi and config.wifi_ssid_prefixes:
                    try:
                        updated_wifi = ensure_wifi_autoconnect(
                            config.wifi_ssid_prefixes,
                            connect_if_disconnected=True,
                        )
                        if updated_wifi:
                            logger.info(
                                "Wi-Fi auto-connect enabled for: %s",
                                ", ".join(updated_wifi),
                            )
                    except OSError:
                        pass

        delay = max(0.0, deadline - time.monotonic())
        event = wait(min(delay, 1.0))
        if event == _STOP:
            return
        if event == _NETWORK:
            clients.clear()
            retry = 0
            # A network change cannot release a password block or shorten a server ban.
            if deadline != math.inf:
                deadline = max(cooldown_until, time.monotonic() + _DEBOUNCE)
            continue
        if config is None or time.monotonic() < deadline:
            continue
        if config_mtime_ns(config_path) != previous_mtime:
            continue

        try:
            result = _check_network(config, clients)
        except (OSError, ValueError, OverflowError):
            result = LoginResult(LoginOutcome.RETRY, "Network check failed.")
        if result != previous_result:
            logger.info("%s %s", result.outcome.value, result.message)
            previous_result = result

        now = time.monotonic()
        if result.outcome in _SUCCESS:
            retry = 0
            deadline = now + config.poll_interval_s
        elif result.outcome == LoginOutcome.BLOCKED:
            clients.clear()
            deadline = math.inf
        elif result.outcome == LoginOutcome.COOLDOWN:
            cooldown_until = now + max(1.0, result.retry_after)
            deadline = cooldown_until
        elif result.outcome == LoginOutcome.OFF_CAMPUS:
            deadline = now + 60
        else:
            deadline = now + _BACKOFF[retry]
            retry = min(retry + 1, len(_BACKOFF) - 1)


def run_daemon(config_path: Path | None = None) -> int:
    """Run until signalled. A duplicate launch exits successfully without touching the owner."""
    if os.name != "nt":
        raise OSError("The WBU daemon requires Windows.")
    kernel = _kernel32()
    with ExitStack() as cleanup:
        # The mutex's existence is the guard. No thread needs to acquire ownership.
        ctypes.set_last_error(0)
        mutex = kernel.CreateMutexW(None, False, MUTEX_NAME)
        error = ctypes.get_last_error()
        if not mutex:
            raise ctypes.WinError(error)
        cleanup.callback(kernel.CloseHandle, mutex)
        if error == _ERROR_ALREADY_EXISTS:
            return 0

        def create_event(name: str | None, manual: bool) -> int:
            event = kernel.CreateEventW(None, manual, False, name)
            if not event:
                raise ctypes.WinError(ctypes.get_last_error())
            cleanup.callback(kernel.CloseHandle, event)
            return event

        stop = create_event(STOP_EVENT_NAME, True)
        if not kernel.ResetEvent(stop):
            raise ctypes.WinError(ctypes.get_last_error())
        network = create_event(None, False)
        handles = (wintypes.HANDLE * 2)(stop, network)

        def wait(seconds: float) -> int:
            result = kernel.WaitForMultipleObjects(2, handles, False, math.ceil(seconds * 1000))
            if result not in (_STOP, _NETWORK, _TIMEOUT):
                raise ctypes.WinError(ctypes.get_last_error())
            return result

        logger = get_logger()
        logger.info("Daemon started.")
        try:
            cleanup.enter_context(watch_network(lambda: kernel.SetEvent(network)))
            _run_loop(config_path, wait, logger)
        except KeyboardInterrupt:
            pass
        finally:
            logger.info("Daemon stopped.")
    return 0
