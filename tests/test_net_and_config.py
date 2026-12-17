"""Unit tests for net_win, config_store, and CLI startup XML helpers."""

from __future__ import annotations

import os
from pathlib import Path
import struct
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from xml.etree import ElementTree as ET

from wbu_autologin import AdapterInfo, AppConfig
from wbu_autologin.cli import (
    _decode_console_bytes,
    _detect_online_defaults,
    build_pyw_arguments,
    build_scheduled_task_xml,
    resolve_pythonw_executable,
)
from wbu_autologin.config_store import (
    config_mtime_ns,
    dpapi_protect,
    dpapi_unprotect,
    get_logger,
    load_config,
    save_config,
)
from wbu_autologin.net_win import (
    build_dns_a_query,
    ensure_wifi_autoconnect,
    get_adapters,
    is_virtual_adapter,
    parse_dns_a_response,
    parse_wlan_profile_names,
    resolve_a,
    watch_network,
)


def _encode_dns_name(host: str) -> bytes:
    return b"".join(bytes([len(p)]) + p.encode("ascii") for p in host.split(".")) + b"\x00"


def _make_dns_response(tx_id: int, host: str, ips: list[str], *, rcode: int = 0, tc: bool = False) -> bytes:
    flags = 0x8180 | (0x0200 if tc else 0) | (rcode & 0x0F)
    header = struct.pack("!HHHHHH", tx_id, flags, 1, len(ips), 0, 0)
    question = _encode_dns_name(host) + struct.pack("!HH", 1, 1)
    answers = bytearray()
    for ip in ips:
        octets = bytes(int(part) for part in ip.split("."))
        # Compression pointer 0xC00C points to question qname at offset 12
        answers.extend(struct.pack("!HHHIH", 0xC00C, 1, 1, 60, 4))
        answers.extend(octets)
    return header + question + bytes(answers)


class TestDnsPacketHelpers(unittest.TestCase):
    def test_build_and_parse_a_record_response(self) -> None:
        tx_id, query = build_dns_a_query("sw.wbu.edu.cn", tx_id=0x2A4F)
        self.assertEqual(tx_id, 0x2A4F)
        self.assertGreater(len(query), 12)

        resp = _make_dns_response(tx_id, "sw.wbu.edu.cn", ["172.16.90.162", "172.16.90.163"])
        ips, tc = parse_dns_a_response(resp, expected_tx_id=tx_id)
        self.assertEqual(ips, ("172.16.90.162", "172.16.90.163"))
        self.assertFalse(tc)

    def test_parse_nxdomain_returns_empty(self) -> None:
        resp = _make_dns_response(0x1111, "sw.wbu.edu.cn", [], rcode=3)
        ips, tc = parse_dns_a_response(resp, expected_tx_id=0x1111)
        self.assertEqual(ips, ())
        self.assertFalse(tc)

    def test_parse_truncated_flag_and_tx_mismatch(self) -> None:
        resp = _make_dns_response(0x2222, "sw.wbu.edu.cn", ["172.16.90.162"], tc=True)
        ips, tc = parse_dns_a_response(resp, expected_tx_id=0x2222)
        self.assertEqual(ips, ("172.16.90.162",))
        self.assertTrue(tc)

        with self.assertRaises(ValueError):
            parse_dns_a_response(resp, expected_tx_id=0x9999)

    def test_resolve_a_literal_ipv4_short_circuits(self) -> None:
        adapter = AdapterInfo(if_index=1, local_ip="127.0.0.1", dns_servers=())
        self.assertEqual(resolve_a("172.16.90.162", adapter), ("172.16.90.162",))


class TestAdapterFilteringAndWatcher(unittest.TestCase):
    def test_virtual_adapter_detection(self) -> None:
        self.assertTrue(is_virtual_adapter("FlClash", "FlClash Tunnel"))
        self.assertTrue(is_virtual_adapter("ZeroTier One [abc]", "ZeroTier Virtual Port"))
        self.assertTrue(is_virtual_adapter("Radmin VPN", "Famatech Radmin VPN Ethernet Adapter"))
        self.assertTrue(is_virtual_adapter("蓝牙网络连接", "Bluetooth Device (Personal Area Network)"))
        self.assertFalse(is_virtual_adapter("WLAN", "Intel(R) Wi-Fi 6 AX201 160MHz"))
        self.assertFalse(is_virtual_adapter("以太网", "Realtek PCIe GbE Family Controller"))

    @unittest.skipUnless(os.name == "nt", "Windows-only adapter enumeration")
    def test_get_adapters_excludes_virtual_and_apipa(self) -> None:
        adapters = get_adapters()
        for adp in adapters:
            self.assertGreater(adp.if_index, 0)
            self.assertFalse(adp.local_ip.startswith("169.254."))
            self.assertFalse(adp.local_ip.startswith("198.18."))
            self.assertFalse(is_virtual_adapter(adp.name, ""))

    @unittest.skipUnless(os.name == "nt", "Windows-only NotifyAddrChange watcher")
    def test_watch_network_enters_and_cancels_cleanly(self) -> None:
        wakes: list[float] = []
        with watch_network(lambda: wakes.append(time.monotonic())):
            time.sleep(0.15)
        # Ensure thread exited cleanly without hanging or throwing
        self.assertTrue(True)


class TestConfigStoreAndDpapi(unittest.TestCase):
    @unittest.skipUnless(os.name == "nt", "Windows-only DPAPI")
    def test_dpapi_roundtrip(self) -> None:
        secret = "Wbu!Pass#2026_中文".encode("utf-8")
        cipher = dpapi_protect(secret)
        self.assertNotIn(b"Wbu!Pass", cipher)
        self.assertEqual(dpapi_unprotect(cipher), secret)

    @unittest.skipUnless(os.name == "nt", "Windows-only DPAPI config storage")
    def test_save_and_load_config_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "config.json"
            self.assertIsNone(config_mtime_ns(cfg_path))
            with self.assertRaises(FileNotFoundError):
                load_config(cfg_path)

            cfg = AppConfig(
                username="20260001",
                password="Secret@Password123",
                isp="cmcc",
                time_limit="120",
                timeout_s=4.5,
                portal_host="sw.wbu.edu.cn",
                poll_interval_s=3.0,
            )
            save_config(cfg, cfg_path)
            raw_text = cfg_path.read_text(encoding="utf-8")
            self.assertNotIn("Secret@Password123", raw_text)
            self.assertIsNotNone(config_mtime_ns(cfg_path))

            loaded = load_config(cfg_path)
            self.assertEqual(loaded, cfg)
            self.assertNotIn("Secret@Password123", repr(loaded))

    def test_invalid_config_raises_value_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "broken.json"
            cfg_path.write_text("{not valid json", encoding="utf-8")
            with self.assertRaises(ValueError):
                load_config(cfg_path)

    def test_rotating_logger_creates_file_without_duplicate_handlers(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            log_path = Path(td) / "test.log"
            logger1 = get_logger(log_path)
            logger2 = get_logger(log_path)
            self.assertIs(logger1, logger2)
            file_handlers = [h for h in logger1.handlers if getattr(h, "baseFilename", None)]
            self.assertEqual(len(file_handlers), 1)
            logger1.info("hello log")
            for h in list(logger1.handlers):
                h.flush()
                logger1.removeHandler(h)
                h.close()
            self.assertIn("hello log", log_path.read_text(encoding="utf-8"))


class TestScheduledTaskXml(unittest.TestCase):
    def test_xml_disables_72h_limit_and_allows_battery(self) -> None:
        xml_str = build_scheduled_task_xml(
            Path(r"C:\Users\Test\AppData\Local\Microsoft\WindowsApps\pythonw3.13.exe"),
            Path(r"D:\app\wbu_autologin.pyw"),
            Path(r"D:\app"),
            r"PC\TestUser",
        )
        root = ET.fromstring(xml_str)
        ns = {"t": "http://schemas.microsoft.com/windows/2004/02/mit/task"}
        self.assertEqual(root.findtext(".//t:ExecutionTimeLimit", namespaces=ns), "PT0S")
        self.assertEqual(root.findtext(".//t:DisallowStartIfOnBatteries", namespaces=ns), "false")
        self.assertEqual(root.findtext(".//t:StopIfGoingOnBatteries", namespaces=ns), "false")
        self.assertEqual(root.findtext(".//t:MultipleInstancesPolicy", namespaces=ns), "IgnoreNew")
        self.assertEqual(root.findtext(".//t:RunLevel", namespaces=ns), "LeastPrivilege")
        self.assertIn("wbu_autologin.pyw", root.findtext(".//t:Arguments", namespaces=ns) or "")

    def test_xml_persists_custom_config_path(self) -> None:
        custom_cfg = Path(r"D:\custom\my_wbu.json")
        xml_str = build_scheduled_task_xml(
            Path(r"C:\Users\Test\AppData\Local\Microsoft\WindowsApps\pythonw3.13.exe"),
            Path(r"D:\app\wbu_autologin.pyw"),
            Path(r"D:\app"),
            r"PC\TestUser",
            config_path=custom_cfg,
        )
        root = ET.fromstring(xml_str)
        ns = {"t": "http://schemas.microsoft.com/windows/2004/02/mit/task"}
        args = root.findtext(".//t:Arguments", namespaces=ns) or ""
        self.assertIn("--config", args)
        self.assertIn(str(custom_cfg.resolve()), args)
        self.assertEqual(args, build_pyw_arguments(Path(r"D:\app\wbu_autologin.pyw"), custom_cfg))

    def test_resolve_pythonw_never_falls_back_to_console_python(self) -> None:
        with (
            patch("wbu_autologin.cli.sys.executable", r"C:\nonexistent_py\python.exe"),
            patch("wbu_autologin.cli.shutil.which", return_value=None),
            patch.dict(os.environ, {"LOCALAPPDATA": r"C:\nonexistent_localappdata"}, clear=False),
        ):
            with self.assertRaises(FileNotFoundError):
                resolve_pythonw_executable()

    def test_decode_console_bytes_handles_gbk_and_utf8(self) -> None:
        gbk_err = "错误: 系统找不到指定的文件。".encode("gbk")
        self.assertEqual(_decode_console_bytes(gbk_err), "错误: 系统找不到指定的文件。")
        utf8_msg = "成功: 已创建计划任务。".encode("utf-8")
        self.assertEqual(_decode_console_bytes(utf8_msg), "成功: 已创建计划任务。")

    def test_detect_online_defaults_extracts_username_and_isp(self) -> None:
        fake_adapter = AdapterInfo(if_index=10, local_ip="10.1.2.3", dns_servers=("172.16.82.18",))
        with (
            patch("wbu_autologin.cli.get_adapters", return_value=[fake_adapter]),
            patch("wbu_autologin.cli._pick_campus_adapter", return_value=(fake_adapter, "172.16.90.162")),
            patch(
                "wbu_autologin.portal.PortalClient.fetch_status_summary",
                return_value={"code": 0, "isp": "cmcc", "online": {"Username": "20269999"}},
            ),
        ):
            self.assertEqual(_detect_online_defaults(), ("20269999", "cmcc"))

        with patch("wbu_autologin.cli.get_adapters", return_value=[]):
            self.assertEqual(_detect_online_defaults(), ("", ""))


class TestWifiAutoConnect(unittest.TestCase):
    def test_parse_wlan_profile_names_english_and_chinese(self) -> None:
        sample = (
            "Profiles on interface WLAN:\r\n"
            "    All User Profile     : WHSXY-5G\r\n"
            "    Current User Profile : WHSXY\r\n"
            "    所有用户配置文件 : whsxy-2.4G\r\n"
            "    当前用户配置文件 ： HomeWiFi\r\n"
            "    All User Profile     : WHSXY-5G\r\n"
        )
        self.assertEqual(
            parse_wlan_profile_names(sample),
            ["WHSXY-5G", "WHSXY", "whsxy-2.4G", "HomeWiFi"],
        )

    @unittest.skipUnless(os.name == "nt", "Windows-only WLAN profile helper")
    def test_ensure_wifi_autoconnect_updates_matching_profiles_and_connects_only_when_disconnected(self) -> None:
        import subprocess

        calls: list[list[str]] = []

        def fake_run(args: list[str], **kwargs) -> subprocess.CompletedProcess[bytes]:
            calls.append(list(args))
            if args[:3] == ["netsh", "wlan", "show"]:
                out = (
                    "    All User Profile     : HomeWiFi\r\n"
                    "    All User Profile     : WHSXY-5G\r\n"
                    "    所有用户配置文件 : whsxy\r\n"
                ).encode("gbk")
                return subprocess.CompletedProcess(args, 0, stdout=out, stderr=b"")
            return subprocess.CompletedProcess(args, 0, stdout=b"ok", stderr=b"")

        # Case 1: disconnected -> sets auto on both WHSXY profiles and connects to the top one
        with (
            patch("wbu_autologin.net_win.subprocess.run", side_effect=fake_run),
            patch("wbu_autologin.net_win.get_adapters", return_value=[]),
        ):
            updated = ensure_wifi_autoconnect(("whsxy",), connect_if_disconnected=True)

        self.assertEqual(updated, ("WHSXY-5G", "whsxy"))
        self.assertIn(
            ["netsh", "wlan", "set", "profileparameter", "name=WHSXY-5G", "connectionmode=auto"],
            calls,
        )
        self.assertIn(
            ["netsh", "wlan", "set", "profileparameter", "name=whsxy", "connectionmode=auto"],
            calls,
        )
        self.assertIn(["netsh", "wlan", "connect", "name=WHSXY-5G"], calls)
        self.assertFalse(any("HomeWiFi" in " ".join(c) for c in calls))

        # Case 2: already connected on another adapter -> updates profiles but NEVER forces wlan connect
        calls.clear()
        fake_nic = AdapterInfo(if_index=5, local_ip="192.168.1.10", dns_servers=("192.168.1.1",))
        with (
            patch("wbu_autologin.net_win.subprocess.run", side_effect=fake_run),
            patch("wbu_autologin.net_win.get_adapters", return_value=[fake_nic]),
        ):
            updated2 = ensure_wifi_autoconnect(("whsxy",), connect_if_disconnected=True)

        self.assertEqual(updated2, ("WHSXY-5G", "whsxy"))
        self.assertFalse(any(c[:3] == ["netsh", "wlan", "connect"] for c in calls))

    @unittest.skipUnless(os.name == "nt", "Windows-only DPAPI config compatibility")
    def test_legacy_config_without_wifi_fields_loads_defaults(self) -> None:
        import base64, json

        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "legacy.json"
            cipher = base64.b64encode(dpapi_protect(b"LegacyPass123")).decode("ascii")
            cfg_path.write_text(
                json.dumps({"version": 1, "username": "20260001", "password_dpapi": cipher}),
                encoding="utf-8",
            )
            loaded = load_config(cfg_path)
            self.assertTrue(loaded.auto_connect_wifi)
            self.assertEqual(loaded.wifi_ssid_prefixes, ("whsxy",))


if __name__ == "__main__":
    unittest.main()
