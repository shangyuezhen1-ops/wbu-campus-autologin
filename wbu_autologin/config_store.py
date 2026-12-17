"""Secure local configuration (Windows DPAPI) and rotating file logger."""

from __future__ import annotations

import base64
import ctypes
from ctypes import wintypes
import json
import logging
from logging.handlers import RotatingFileHandler
import os
from pathlib import Path
import sys
import tempfile

from . import AppConfig

__all__ = [
    "APP_DIR_NAME",
    "default_app_dir",
    "default_config_path",
    "default_log_path",
    "dpapi_protect",
    "dpapi_unprotect",
    "load_config",
    "save_config",
    "config_mtime_ns",
    "get_logger",
]

APP_DIR_NAME = "WbuCampusAutoLogin"
CRYPTPROTECT_UI_FORBIDDEN = 0x01
LOGGER_NAME = "wbu_autologin"


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_ubyte)),
    ]


def default_app_dir() -> Path:
    base = os.getenv("LOCALAPPDATA")
    if base:
        return Path(base) / APP_DIR_NAME
    return Path.home() / f".{APP_DIR_NAME.lower()}"


def default_config_path() -> Path:
    return default_app_dir() / "config.json"


def default_log_path() -> Path:
    return default_app_dir() / "daemon.log"


def dpapi_protect(plaintext: bytes, *, description: str = "WbuCampusAutoLogin") -> bytes:
    """Encrypt bytes for the current Windows user via CryptProtectData."""
    if os.name != "nt":
        raise OSError("Windows DPAPI is only available on Windows")

    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB),
        wintypes.LPCWSTR,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(_DATA_BLOB),
    ]
    crypt32.CryptProtectData.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    buf = (ctypes.c_ubyte * len(plaintext)).from_buffer_copy(plaintext) if plaintext else None
    blob_in = _DATA_BLOB(len(plaintext), buf)
    blob_out = _DATA_BLOB()

    ok = crypt32.CryptProtectData(
        ctypes.byref(blob_in),
        description,
        None,
        None,
        None,
        CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(blob_out),
    )
    if not ok:
        err = ctypes.get_last_error()
        raise OSError(err, f"CryptProtectData failed with error {err}")

    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        if blob_out.pbData:
            kernel32.LocalFree(blob_out.pbData)


def dpapi_unprotect(ciphertext: bytes) -> bytes:
    """Decrypt current-user Windows DPAPI bytes via CryptUnprotectData."""
    if os.name != "nt":
        raise OSError("Windows DPAPI is only available on Windows")

    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(_DATA_BLOB),
    ]
    crypt32.CryptUnprotectData.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    if not ciphertext:
        raise ValueError("Encrypted credential payload is empty")

    buf = (ctypes.c_ubyte * len(ciphertext)).from_buffer_copy(ciphertext)
    blob_in = _DATA_BLOB(len(ciphertext), buf)
    blob_out = _DATA_BLOB()

    ok = crypt32.CryptUnprotectData(
        ctypes.byref(blob_in),
        None,
        None,
        None,
        None,
        CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(blob_out),
    )
    if not ok:
        err = ctypes.get_last_error()
        raise OSError(err, f"CryptUnprotectData failed with error {err}")

    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        if blob_out.pbData:
            kernel32.LocalFree(blob_out.pbData)


def _validate_config(config: AppConfig) -> None:
    if not isinstance(config.username, str) or not config.username.strip():
        raise ValueError("username must be a non-empty string")
    if not isinstance(config.password, str) or not config.password:
        raise ValueError("password must be a non-empty string")
    if config.timeout_s <= 0:
        raise ValueError("timeout_s must be positive")
    if config.poll_interval_s <= 0:
        raise ValueError("poll_interval_s must be positive")
    if not isinstance(config.portal_host, str) or not config.portal_host.strip():
        raise ValueError("portal_host must be a non-empty string")
    if not isinstance(config.auto_connect_wifi, bool):
        raise ValueError("auto_connect_wifi must be a boolean")
    if not isinstance(config.wifi_ssid_prefixes, tuple) or any(
        not isinstance(p, str) or not p.strip() for p in config.wifi_ssid_prefixes
    ):
        raise ValueError("wifi_ssid_prefixes must be a tuple of non-empty strings")


def save_config(config: AppConfig, path: Path | None = None) -> None:
    """Atomically write config JSON with DPAPI-encrypted password."""
    _validate_config(config)
    target = Path(path) if path is not None else default_config_path()
    target.parent.mkdir(parents=True, exist_ok=True)

    encrypted = dpapi_protect(config.password.encode("utf-8"))
    payload = {
        "version": 1,
        "username": config.username.strip(),
        "password_dpapi": base64.b64encode(encrypted).decode("ascii"),
        "isp": (config.isp or "local").strip() or "local",
        "time_limit": str(config.time_limit or "").strip(),
        "timeout_s": float(config.timeout_s),
        "portal_host": config.portal_host.strip(),
        "poll_interval_s": float(config.poll_interval_s),
        "auto_connect_wifi": bool(config.auto_connect_wifi),
        "wifi_ssid_prefixes": [p.strip() for p in config.wifi_ssid_prefixes if p.strip()],
    }
    serialized = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"

    fd, tmp_name = tempfile.mkstemp(prefix=".cfg_", suffix=".tmp", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(serialized)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, target)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def load_config(path: Path | None = None) -> AppConfig:
    """Load config JSON and decrypt password via Windows DPAPI."""
    target = Path(path) if path is not None else default_config_path()
    if not target.exists():
        raise FileNotFoundError(f"Config file not found: {target}")

    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in config file {target}: {exc}") from exc

    if not isinstance(raw, dict):
        raise ValueError("Config root must be a JSON object")

    username = raw.get("username")
    password_b64 = raw.get("password_dpapi")
    if not isinstance(username, str) or not username.strip():
        raise ValueError("Config missing valid 'username'")
    if not isinstance(password_b64, str) or not password_b64.strip():
        raise ValueError("Config missing valid 'password_dpapi'")

    try:
        ciphertext = base64.b64decode(password_b64.encode("ascii"), validate=True)
    except Exception as exc:
        raise ValueError("Config 'password_dpapi' is not valid base64") from exc

    plaintext_bytes = dpapi_unprotect(ciphertext)
    try:
        password = plaintext_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("Decrypted password is not valid UTF-8") from exc

    try:
        timeout_s = float(raw.get("timeout_s", 3.0))
        poll_interval_s = float(raw.get("poll_interval_s", 5.0))
    except (TypeError, ValueError) as exc:
        raise ValueError("Numeric config field is invalid") from exc

    raw_auto_wifi = raw.get("auto_connect_wifi", True)
    if not isinstance(raw_auto_wifi, bool):
        raise ValueError("Config 'auto_connect_wifi' must be a boolean")

    raw_prefixes = raw.get("wifi_ssid_prefixes", ["whsxy"])
    if not isinstance(raw_prefixes, list) or any(not isinstance(p, str) for p in raw_prefixes):
        raise ValueError("Config 'wifi_ssid_prefixes' must be a list of strings")
    wifi_ssid_prefixes = tuple(p.strip() for p in raw_prefixes if p.strip())

    config = AppConfig(
        username=username.strip(),
        password=password,
        isp=str(raw.get("isp", "local") or "local").strip() or "local",
        time_limit=str(raw.get("time_limit", "") or "").strip(),
        timeout_s=timeout_s,
        portal_host=str(raw.get("portal_host", "sw.wbu.edu.cn") or "sw.wbu.edu.cn").strip() or "sw.wbu.edu.cn",
        poll_interval_s=poll_interval_s,
        auto_connect_wifi=raw_auto_wifi,
        wifi_ssid_prefixes=wifi_ssid_prefixes,
    )
    _validate_config(config)
    return config


def config_mtime_ns(path: Path | None = None) -> int | None:
    """Return config file mtime in nanoseconds, or None if missing."""
    target = Path(path) if path is not None else default_config_path()
    try:
        return target.stat().st_mtime_ns
    except FileNotFoundError:
        return None
    except OSError:
        return None


def get_logger(log_path: Path | None = None) -> logging.Logger:
    """Return rotating file logger safe for both console and windowless pythonw.exe."""
    target = Path(log_path) if log_path is not None else default_log_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    resolved = str(target.resolve())

    logger = logging.getLogger(LOGGER_NAME)
    logger.setLevel(logging.INFO)
    logger.propagate = False

    # Reuse existing handler if already attached for the same file path
    for handler in list(logger.handlers):
        if isinstance(handler, RotatingFileHandler) and getattr(handler, "baseFilename", None) == resolved:
            return logger

    # Close stale file handlers if switching log path (e.g., in tests)
    for handler in list(logger.handlers):
        if isinstance(handler, RotatingFileHandler):
            logger.removeHandler(handler)
            handler.close()

    file_handler = RotatingFileHandler(
        resolved,
        maxBytes=1_048_576,
        backupCount=3,
        encoding="utf-8",
        delay=True,
    )
    file_handler.setFormatter(
        logging.Formatter(
            fmt="%(asctime)s [%(levelname)s] %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )
    )
    logger.addHandler(file_handler)

    # Avoid emitting to sys.stderr when launched windowless under pythonw.exe
    if sys.stderr is None:
        for handler in list(logger.handlers):
            if isinstance(handler, logging.StreamHandler) and not isinstance(handler, RotatingFileHandler):
                logger.removeHandler(handler)

    return logger
