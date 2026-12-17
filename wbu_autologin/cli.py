"""Command-line interface and Windows silent startup installer for WBU campus auto-login."""

from __future__ import annotations

import argparse
from dataclasses import replace
import getpass
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
from xml.sax.saxutils import escape as xml_escape

from . import AdapterInfo, AppConfig, LoginOutcome, LoginResult
from .config_store import (
    default_config_path,
    default_log_path,
    load_config,
    save_config,
)
from .net_win import ensure_wifi_autoconnect, get_adapters

TASK_NAME = "WbuCampusAutoLogin"
RUN_REG_PATH = r"Software\Microsoft\Windows\CurrentVersion\Run"
RUN_REG_VALUE = "WbuCampusAutoLogin"
CREATE_NO_WINDOW = 0x08000000
DETACHED_PROCESS = 0x00000008

ISP_LABELS = {
    "local": "校园网默认 (local)",
    "cmcc": "中国移动 (cmcc)",
    "ctcc": "中国电信 (ctcc)",
    "cucc": "中国联通 (cucc)",
}


def project_root() -> Path:
    return Path(__file__).resolve().parent.parent


def pyw_entry_path() -> Path:
    return project_root() / "wbu_autologin.pyw"


def resolve_pythonw_executable() -> Path:
    """Resolve a stable windowless pythonw executable path on Windows.

    For Microsoft Store Python, prefer the stable per-user WindowsApps alias
    over a version-specific package folder under Program Files\\WindowsApps.
    Raises FileNotFoundError instead of falling back to console python.exe.
    """
    exe = Path(sys.executable)
    local_appdata = os.getenv("LOCALAPPDATA", "")
    if local_appdata and "windowsapps" in str(exe).lower():
        alias_dir = Path(local_appdata) / "Microsoft" / "WindowsApps"
        ver = f"{sys.version_info.major}.{sys.version_info.minor}"
        for name in (f"pythonw{ver}.exe", "pythonw.exe"):
            candidate = alias_dir / name
            if candidate.exists():
                return candidate

    sibling = exe.with_name("pythonw.exe")
    if sibling.exists():
        return sibling

    found = shutil.which("pythonw")
    if found:
        return Path(found)

    raise FileNotFoundError("未找到无窗解释器 pythonw.exe，无法以无窗方式启动。")


def _current_windows_user() -> str:
    domain = os.getenv("USERDOMAIN", "").strip()
    user = os.getenv("USERNAME", "").strip()
    if domain and user:
        return f"{domain}\\{user}"
    return user


def build_pyw_arguments(script_pyw: Path, config_path: Path | None = None) -> str:
    """Format quoted arguments for pythonw.exe, persisting --config when custom."""
    parts = [f'"{script_pyw.resolve()}"']
    if config_path is not None:
        parts.append(f'--config "{config_path.resolve()}"')
    return " ".join(parts)


def build_scheduled_task_xml(
    pythonw: Path,
    script_pyw: Path,
    workdir: Path,
    user_id: str,
    *,
    config_path: Path | None = None,
) -> str:
    """Generate current-user Logon Scheduled Task XML with no 72h limit and battery support."""
    cmd = xml_escape(str(pythonw))
    args = xml_escape(build_pyw_arguments(script_pyw, config_path))
    cwd = xml_escape(str(workdir))
    uid = xml_escape(user_id)
    user_elem = f"      <UserId>{uid}</UserId>\r\n" if uid else ""
    return (
        '<?xml version="1.0" encoding="UTF-16"?>\r\n'
        '<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">\r\n'
        "  <RegistrationInfo>\r\n"
        "    <Description>Wuhan Business University silent campus network auto-login daemon</Description>\r\n"
        "  </RegistrationInfo>\r\n"
        "  <Triggers>\r\n"
        "    <LogonTrigger>\r\n"
        "      <Enabled>true</Enabled>\r\n"
        f"{user_elem}"
        "    </LogonTrigger>\r\n"
        "  </Triggers>\r\n"
        "  <Principals>\r\n"
        '    <Principal id="Author">\r\n'
        f"{user_elem}"
        "      <LogonType>InteractiveToken</LogonType>\r\n"
        "      <RunLevel>LeastPrivilege</RunLevel>\r\n"
        "    </Principal>\r\n"
        "  </Principals>\r\n"
        "  <Settings>\r\n"
        "    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\r\n"
        "    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\r\n"
        "    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\r\n"
        "    <AllowHardTerminate>true</AllowHardTerminate>\r\n"
        "    <StartWhenAvailable>true</StartWhenAvailable>\r\n"
        "    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>\r\n"
        "    <IdleSettings>\r\n"
        "      <StopOnIdleEnd>false</StopOnIdleEnd>\r\n"
        "      <RestartOnIdle>false</RestartOnIdle>\r\n"
        "    </IdleSettings>\r\n"
        "    <AllowStartOnDemand>true</AllowStartOnDemand>\r\n"
        "    <Enabled>true</Enabled>\r\n"
        "    <Hidden>false</Hidden>\r\n"
        "    <RunOnlyIfIdle>false</RunOnlyIfIdle>\r\n"
        "    <WakeToRun>false</WakeToRun>\r\n"
        "    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\r\n"
        "    <Priority>7</Priority>\r\n"
        "  </Settings>\r\n"
        '  <Actions Context="Author">\r\n'
        "    <Exec>\r\n"
        f"      <Command>{cmd}</Command>\r\n"
        f"      <Arguments>{args}</Arguments>\r\n"
        f"      <WorkingDirectory>{cwd}</WorkingDirectory>\r\n"
        "    </Exec>\r\n"
        "  </Actions>\r\n"
        "</Task>\r\n"
    )


def _decode_console_bytes(data: bytes) -> str:
    if not data:
        return ""
    for enc in ("utf-8", "mbcs", "gbk"):
        try:
            return data.decode(enc)
        except (LookupError, UnicodeDecodeError):
            continue
    return data.decode("utf-8", errors="replace")


def _run_hidden(args: list[str]) -> subprocess.CompletedProcess[str]:
    raw = subprocess.run(
        args,
        capture_output=True,
        creationflags=CREATE_NO_WINDOW if os.name == "nt" else 0,
        timeout=15,
    )
    return subprocess.CompletedProcess(
        args=raw.args,
        returncode=raw.returncode,
        stdout=_decode_console_bytes(raw.stdout),
        stderr=_decode_console_bytes(raw.stderr),
    )


def _query_scheduled_task_installed() -> bool:
    if os.name != "nt":
        return False
    try:
        res = _run_hidden(["schtasks", "/Query", "/TN", TASK_NAME])
    except (OSError, subprocess.TimeoutExpired):
        return False
    return res.returncode == 0


def _query_hkcu_run_value() -> str | None:
    if os.name != "nt":
        return None
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_REG_PATH, 0, winreg.KEY_READ) as key:
            val, _ = winreg.QueryValueEx(key, RUN_REG_VALUE)
            return str(val)
    except FileNotFoundError:
        return None
    except OSError:
        return None


def _set_hkcu_run_value(command_line: str) -> None:
    import winreg

    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, RUN_REG_PATH) as key:
        winreg.SetValueEx(key, RUN_REG_VALUE, 0, winreg.REG_SZ, command_line)


def _delete_hkcu_run_value() -> bool:
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_REG_PATH, 0, winreg.KEY_SET_VALUE) as key:
            winreg.DeleteValue(key, RUN_REG_VALUE)
            return True
    except FileNotFoundError:
        return False
    except OSError:
        return False


def start_background_daemon(config_path: Path | None = None) -> tuple[bool, str]:
    """Launch wbu_autologin.pyw silently with pythonw.exe (no console window)."""
    from .daemon import is_daemon_running

    if is_daemon_running():
        return True, "后台守护进程已在运行中。"

    try:
        pythonw = resolve_pythonw_executable()
    except FileNotFoundError as exc:
        return False, str(exc)

    entry = pyw_entry_path()
    if not entry.exists():
        return False, f"找不到入口文件: {entry}"

    cmd = [str(pythonw), str(entry)]
    if config_path is not None:
        cmd.extend(["--config", str(config_path.resolve())])

    flags = (DETACHED_PROCESS | CREATE_NO_WINDOW) if os.name == "nt" else 0
    proc = subprocess.Popen(
        cmd,
        cwd=str(project_root()),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        close_fds=True,
        creationflags=flags,
    )

    deadline = time.monotonic() + 4.0
    while time.monotonic() < deadline:
        if is_daemon_running():
            return True, f"已无窗启动后台守护进程 ({pythonw.name})。"
        if proc.poll() is not None:
            return False, f"后台守护进程提前退出 (exit={proc.returncode})，请查看日志: {default_log_path()}"
        time.sleep(0.15)
    return False, f"等待守护进程就绪超时，请查看日志排查: {default_log_path()}"


def stop_background_daemon() -> tuple[bool, str]:
    """Signal the running daemon to exit cleanly."""
    from .daemon import is_daemon_running, request_stop

    if not is_daemon_running():
        return True, "后台守护进程当前未运行。"

    signaled = request_stop()
    if not signaled:
        return False, "未能找到守护进程的停止事件句柄。"

    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        if not is_daemon_running():
            return True, "后台守护进程已安全停止。"
        time.sleep(0.15)
    return False, "已发送停止信号，但守护进程在 5 秒内尚未退出。"


def install_startup(config_path: Path | None = None, *, start_now: bool = True) -> int:
    """Register zero-window logon auto-start via Scheduled Task (HKCU Run fallback)."""
    if os.name != "nt":
        print("开机自启安装仅支持 Windows 系统。")
        return 1

    try:
        pythonw = resolve_pythonw_executable()
    except FileNotFoundError as exc:
        print(str(exc))
        return 1

    entry = pyw_entry_path()
    if not entry.exists():
        print(f"找不到无窗入口文件: {entry}")
        return 1

    resolved_cfg = config_path.resolve() if config_path is not None else None
    user_id = _current_windows_user()
    xml_text = build_scheduled_task_xml(
        pythonw, entry, project_root(), user_id, config_path=resolved_cfg
    )

    installed_via = ""
    tmp_path: Path | None = None
    try:
        fd, tmp_name = tempfile.mkstemp(prefix="wbu_task_", suffix=".xml")
        tmp_path = Path(tmp_name)
        with os.fdopen(fd, "wb") as fh:
            fh.write(xml_text.encode("utf-16"))
        try:
            res = _run_hidden(["schtasks", "/Create", "/TN", TASK_NAME, "/XML", str(tmp_path), "/F"])
            if res.returncode == 0:
                installed_via = f"Windows 计划任务 ({TASK_NAME}, 无 72 小时限制, 电池供电可运行)"
                # Clean up any stale HKCU Run entry so we do not register twice
                _delete_hkcu_run_value()
            else:
                err_msg = (res.stderr or res.stdout or "").strip()
                print(f"计划任务注册失败 ({err_msg})，自动回退到当前用户启动项 (HKCU\\...\\Run)...")
        except (OSError, subprocess.TimeoutExpired) as exc:
            print(f"调用 schtasks 异常 ({exc})，自动回退到当前用户启动项 (HKCU\\...\\Run)...")
    finally:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)

    if not installed_via:
        cmd_line = f'"{pythonw}" {build_pyw_arguments(entry, resolved_cfg)}'
        _set_hkcu_run_value(cmd_line)
        installed_via = f"HKCU\\{RUN_REG_PATH}\\{RUN_REG_VALUE}"

    print(f"开机无窗自启已安装: {installed_via}")
    print(f"无窗解释器: {pythonw}")
    print(f"守护入口:   {entry}")
    if resolved_cfg is not None:
        print(f"绑定配置:   {resolved_cfg}")

    if start_now:
        ok, msg = start_background_daemon(config_path=resolved_cfg)
        print(msg)
        return 0 if ok else 1

    try:
        cfg_for_wifi = load_config(resolved_cfg)
        prefixes = cfg_for_wifi.wifi_ssid_prefixes if cfg_for_wifi.auto_connect_wifi else ()
    except Exception:
        prefixes = ("whsxy",)
    if prefixes:
        updated = ensure_wifi_autoconnect(prefixes, connect_if_disconnected=False)
        if updated:
            print(f"已开启校园 Wi-Fi 自动连接: {', '.join(updated)}")
    return 0


def uninstall_startup() -> int:
    """Remove Scheduled Task / HKCU Run entry and stop running daemon."""
    if os.name != "nt":
        print("开机自启卸载仅支持 Windows 系统。")
        return 1

    removed_any = False
    had_error = False
    if _query_scheduled_task_installed():
        try:
            res = _run_hidden(["schtasks", "/Delete", "/TN", TASK_NAME, "/F"])
            if res.returncode == 0:
                print(f"已移除 Windows 计划任务: {TASK_NAME}")
                removed_any = True
            else:
                print(f"移除计划任务失败: {(res.stderr or res.stdout).strip()}")
                had_error = True
        except (OSError, subprocess.TimeoutExpired) as exc:
            print(f"移除计划任务异常: {exc}")
            had_error = True

    if _delete_hkcu_run_value():
        print(f"已移除注册表启动项: HKCU\\{RUN_REG_PATH}\\{RUN_REG_VALUE}")
        removed_any = True

    if not removed_any and not had_error:
        print("未检测到已安装的开机自启项。")

    ok, msg = stop_background_daemon()
    print(msg)
    return 0 if (ok and not had_error) else 1


def _pick_campus_adapter(
    adapters: list[AdapterInfo],
    cfg: AppConfig,
) -> tuple[AdapterInfo | None, str | None]:
    from .portal import PortalClient

    for adapter in adapters:
        client = PortalClient(cfg, adapter)
        try:
            portal_ip = client.resolve_portal_ip()
        except (OSError, ValueError):
            continue
        if portal_ip is not None:
            return adapter, portal_ip
    return (adapters[0], None) if adapters else (None, None)


def _run_login_once(cfg: AppConfig) -> LoginResult:
    """Run a single check/login pass using the same campus-NIC selection as daemon._check_network."""
    from .daemon import _check_network

    return _check_network(cfg, {})


def cmd_status(config_path: Path | None) -> int:
    """Print read-only diagnostic status without exposing passwords or tokens."""
    from .daemon import is_daemon_running
    from .portal import PortalClient

    cfg_path = config_path or default_config_path()
    print("=== WBU 校园网自动登录诊断 ===")
    print(f"配置文件:   {cfg_path}")
    print(f"日志文件:   {default_log_path()}")

    cfg: AppConfig | None = None
    portal_host = "sw.wbu.edu.cn"
    if cfg_path.exists():
        try:
            cfg = load_config(cfg_path)
            portal_host = cfg.portal_host
            print(
                f"账号配置:   已配置 (用户: {cfg.username}, ISP: {cfg.isp}, 轮询: {cfg.poll_interval_s}s, "
                f"Wi-Fi自动连接: {'开启' if cfg.auto_connect_wifi else '关闭'})"
            )
        except Exception as exc:
            print(f"账号配置:   读取异常 ({exc})")
    else:
        print("账号配置:   尚未配置 (请运行 setup)")

    running = is_daemon_running()
    print(f"后台守护:   {'运行中' if running else '未运行'}")

    task_ok = _query_scheduled_task_installed()
    run_val = _query_hkcu_run_value()
    startup_desc = []
    if task_ok:
        startup_desc.append(f"计划任务({TASK_NAME})")
    if run_val:
        startup_desc.append("HKCU Run")
    print(f"开机自启:   {', '.join(startup_desc) if startup_desc else '未安装'}")

    adapters = get_adapters()
    if not adapters:
        print("物理网卡:   未检测到已连接的物理以太网或无线网卡")
        return 0

    print(f"物理网卡:   检测到 {len(adapters)} 个候选接口")
    for idx, adp in enumerate(adapters, start=1):
        dns_str = ", ".join(adp.dns_servers) if adp.dns_servers else "(无)"
        print(f"  [{idx}] {adp.name} (ifIndex={adp.if_index}, IP={adp.local_ip}, MAC={adp.mac or '-'}, DNS={dns_str})")

    probe_cfg = cfg or AppConfig(username="_readonly_", password="_readonly_", portal_host=portal_host)
    selected, portal_ip = _pick_campus_adapter(adapters, probe_cfg)
    if selected is None:
        return 0

    print(f"校内解析:   {portal_host} -> {portal_ip if portal_ip else '未解析到内网门户(可能不在校园网)'}")

    client = PortalClient(probe_cfg, selected)
    probe = client.probe()
    probe_text = {True: "已联网 (外网 204 通过)", False: "未联网 / 已被门户拦截", None: "探测超时或不确定"}[probe.online]
    print(f"外网探测:   {probe_text}")

    if portal_ip and hasattr(client, "fetch_status_summary"):
        summary = client.fetch_status_summary()
        if summary:
            is_online = str(summary.get("code", "")) == "0"
            online_flag = "在线" if is_online else "离线"
            online_info = summary.get("online") if isinstance(summary.get("online"), dict) else {}
            user_str = online_info.get("Username") or "-"
            isp_str = summary.get("isp") or "-"
            dial_str = summary.get("dialCode") or summary.get("dialMsg") or "-"
            print(f"门户状态:   {online_flag} (账号={user_str}, ISP={isp_str}, 拨号状态={dial_str})")
        else:
            print("门户状态:   无法获取 /api/account/status")
    return 0


def cmd_login(config_path: Path | None) -> int:
    """Perform a single check-and-login pass."""
    try:
        cfg = load_config(config_path)
    except FileNotFoundError:
        print(f"尚未找到配置文件: {config_path or default_config_path()}")
        print("请先运行: python -m wbu_autologin.cli setup")
        return 2
    except (ValueError, OSError) as exc:
        print(f"读取配置失败: {exc}")
        return 2

    result = _run_login_once(cfg)
    print(f"[{result.outcome.value}] {result.message}")
    if result.outcome in (LoginOutcome.ONLINE, LoginOutcome.LOGGED_IN, LoginOutcome.REDIALED):
        return 0
    return 1


def _detect_online_defaults(portal_host: str = "sw.wbu.edu.cn") -> tuple[str, str]:
    """Read-only probe of current online WBU session to prefill username/ISP hint."""
    from .portal import PortalClient

    try:
        adapters = get_adapters()
        if not adapters:
            return "", ""
        probe_cfg = AppConfig(username="_readonly_", password="_readonly_", portal_host=portal_host)
        selected, portal_ip = _pick_campus_adapter(adapters, probe_cfg)
        if selected is None or not portal_ip:
            return "", ""
        client = PortalClient(probe_cfg, selected)
        summary = client.fetch_status_summary()
        if not summary or str(summary.get("code", "")) != "0":
            return "", ""
        online_info = summary.get("online") if isinstance(summary.get("online"), dict) else {}
        username = str(online_info.get("Username") or "").strip()
        isp = str(summary.get("isp") or "").strip().lower()
        return username, isp
    except Exception:
        return "", ""


def _read_password_masked(prompt: str) -> str:
    """Read a password showing '*' feedback on interactive Windows consoles."""
    if os.name == "nt" and sys.stdin is not None and sys.stdin.isatty():
        import msvcrt

        sys.stdout.write(prompt)
        sys.stdout.flush()
        chars: list[str] = []
        while True:
            ch = msvcrt.getwch()
            if ch in ("\r", "\n"):
                sys.stdout.write("\n")
                sys.stdout.flush()
                return "".join(chars)
            if ch == "\x03":
                sys.stdout.write("\n")
                sys.stdout.flush()
                raise KeyboardInterrupt
            if ch in ("\b", "\x7f"):
                if chars:
                    chars.pop()
                    sys.stdout.write("\b \b")
                    sys.stdout.flush()
                continue
            if ch in ("\x00", "\xe0"):
                # Consume second code of special keys (arrows, F-keys)
                msvcrt.getwch()
                continue
            if ch.isprintable():
                chars.append(ch)
                sys.stdout.write("*")
                sys.stdout.flush()
    return getpass.getpass(prompt)


def cmd_setup(config_path: Path | None) -> int:
    """Interactive first-time setup wizard (encrypts password with Windows DPAPI)."""
    target = config_path or default_config_path()
    print("=== 武汉商学院 (WBU) 校园网无窗自动登录配置向导 ===")
    print(f"配置将加密保存至: {target}")
    print("密码仅用当前 Windows 用户的 DPAPI 加密存储，绝不以明文落盘。\n")

    existing: AppConfig | None = None
    if target.exists():
        try:
            existing = load_config(target)
            print(f"检测到已有配置 (学号/工号: {existing.username}, ISP: {existing.isp})，直接回车可保留原值。")
        except Exception:
            pass

    portal_host = existing.portal_host if existing else "sw.wbu.edu.cn"
    detected_user, detected_isp = _detect_online_defaults(portal_host)
    if not existing and detected_user:
        print(f"已从当前在线的校园网门户自动识别到学号: {detected_user}（直接回车即可使用）")

    default_user = existing.username if existing else detected_user
    prompt_user = f"请输入学号/工号 [{default_user}]: " if default_user else "请输入学号/工号: "
    username = input(prompt_user).strip() or default_user
    if not username:
        print("学号/工号不能为空。")
        return 2

    pwd_prompt = (
        "请输入或右键粘贴校园网密码 (星号保护，直接回车保留原密码): "
        if existing
        else "请输入或右键粘贴校园网密码 (星号保护): "
    )
    password = _read_password_masked(pwd_prompt)
    if not password and existing:
        password = existing.password
    if not password:
        print("密码不能为空。")
        return 2
    print(f"已读取密码（共 {len(password)} 位）。")

    default_isp = existing.isp if existing else "local"
    print("\n可选运营商标识:")
    for code, label in ISP_LABELS.items():
        print(f"  - {code}: {label}")
    if detected_isp and detected_isp != "local":
        print(f"提示: 当前在线会话绑定运营商为 {detected_isp}；门户网页端默认提交 local，一般直接回车即可。")
    isp = input(f"请选择运营商 [{default_isp}]: ").strip().lower() or default_isp

    default_poll = existing.poll_interval_s if existing else 5.0
    poll_raw = input(f"在线巡检间隔秒数 (默认 {default_poll:g} 秒，断网事件会立刻触发): ").strip()
    try:
        poll_interval = float(poll_raw) if poll_raw else default_poll
        if poll_interval < 1.0:
            poll_interval = 1.0
    except ValueError:
        print("轮询间隔无效，将使用默认值 5 秒。")
        poll_interval = 5.0

    if existing is not None:
        cfg = replace(
            existing,
            username=username,
            password=password,
            isp=isp,
            poll_interval_s=poll_interval,
        )
    else:
        cfg = AppConfig(
            username=username,
            password=password,
            isp=isp,
            poll_interval_s=poll_interval,
        )
    save_config(cfg, target)
    print("\n配置已使用 Windows DPAPI 加密保存成功！")

    test_result: LoginResult | None = None
    ans_test = input("是否现在立即测试一次在线状态/登录？[Y/n]: ").strip().lower()
    if ans_test in ("", "y", "yes"):
        test_result = _run_login_once(cfg)
        print(f"[{test_result.outcome.value}] {test_result.message}")

    blocked_or_cooldown = test_result is not None and test_result.outcome in (
        LoginOutcome.BLOCKED,
        LoginOutcome.COOLDOWN,
    )
    if blocked_or_cooldown:
        print("\n提示: 刚才的测试返回了认证阻断或冷却状态，建议先核对账号/密码或等待冷却结束。")
        ans_install = input("是否仍要安装开机无窗自启（暂不立即启动后台）？[y/N]: ").strip().lower()
        if ans_install in ("y", "yes"):
            return install_startup(config_path=config_path, start_now=False)
        return 1

    ans_install = input("\n是否安装开机无窗自启并立即在后台启动守护进程？[Y/n]: ").strip().lower()
    if ans_install in ("", "y", "yes"):
        return install_startup(config_path=config_path, start_now=True)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wbu-autologin",
        description="武汉商学院校园网无窗自动登录与断网秒连守护工具",
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=None,
        help="自定义配置文件路径 (默认位于 %%LOCALAPPDATA%%\\WbuCampusAutoLogin\\config.json)",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("setup", help="交互式配置账号密码 (Windows DPAPI 加密) 并可选安装开机无窗自启")
    sub.add_parser("login", help="执行一次检查并在离线时立即登录")
    sub.add_parser("status", help="只读诊断当前网卡、校内 DNS、门户与后台守护状态")
    sub.add_parser("daemon", help="在当前进程中运行断网重连守护循环")
    sub.add_parser("start", help="以无窗方式在后台启动守护进程")
    sub.add_parser("stop", help="安全停止正在后台运行的守护进程")
    p_inst = sub.add_parser("install-startup", help="安装开机无窗自启 (计划任务，回退 HKCU Run)")
    p_inst.add_argument("--no-start", action="store_true", help="仅安装开机自启，不立即启动后台守护")
    sub.add_parser("uninstall-startup", help="移除开机自启并停止后台守护进程")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "setup":
        return cmd_setup(args.config)
    if args.command == "login":
        return cmd_login(args.config)
    if args.command == "status":
        return cmd_status(args.config)
    if args.command == "daemon":
        from .daemon import run_daemon

        return run_daemon(config_path=args.config)
    if args.command == "start":
        ok, msg = start_background_daemon(config_path=args.config)
        print(msg)
        return 0 if ok else 1
    if args.command == "stop":
        ok, msg = stop_background_daemon()
        print(msg)
        return 0 if ok else 1
    if args.command == "install-startup":
        return install_startup(config_path=args.config, start_now=not args.no_start)
    if args.command == "uninstall-startup":
        return uninstall_startup()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
