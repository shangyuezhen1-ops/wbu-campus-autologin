"""Loopback HTTP, deterministic scheduling, and isolated Windows kernel objects."""

from contextlib import nullcontext
from dataclasses import replace
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import unittest
from unittest.mock import Mock, patch
from urllib.parse import parse_qsl, urlsplit
from uuid import uuid4

from wbu_autologin import AdapterInfo, AppConfig, LoginOutcome as O, LoginResult, daemon, portal

CONFIG = AppConfig("student+1", "mock & 密码=+", timeout_s=2)
NIC = AdapterInfo(10, "10.1.2.3", ("10.1.2.1",), "aa:bb:cc:dd:ee:ff")
PROBE, ENTRY, NAS, CSRF = "/generate_204", "/api/r/default", "/api/r/16", "/api/csrf-token"
STATUS, CHECK, LOGIN, REDIAL = ("/api/account/" + x for x in ("status", "check", "login", "redial"))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        s = self.server
        url = urlsplit(self.path)
        path = url.path
        s.calls.append(path)
        headers = {}
        status, body = 200, s.answers.get(path, {})
        host = "probe.test" if path == PROBE else CONFIG.portal_host
        if self.headers.get("Host") != f"{host}:{s.server_port}":
            s.errors.append("wrong Host")
        session = self.headers.get("Cookie"), self.headers.get("X-CSRF-Token")
        if path in (STATUS, CHECK, LOGIN, REDIAL):
            if session != ("yudear=sid123", "csrf123"):
                s.errors.append("missing session")
                self.send_error(403)
                return
        elif session != (None, None):
            s.errors.append("session leaked")
        if self.command == "POST":
            if self.headers.get_content_type() != "application/x-www-form-urlencoded":
                s.errors.append("incorrect form encoding")
            data = self.rfile.read(int(self.headers["Content-Length"])).decode()
            s.posts.append((path, dict(parse_qsl(data, keep_blank_values=True))))
        if path == PROBE:
            status = s.probes.pop(0) if len(s.probes) > 1 else s.probes[0]
        if path in s.redirects and status != 204:
            status, headers["Location"] = 302, s.redirects[path]
        if path == CSRF and s.cookie:
            headers["Set-Cookie"] = "yudear=sid123; Path=/; HttpOnly"
        if path == STATUS:
            s.query = dict(parse_qsl(url.query))
        payload = b"" if status in (204, 302) else json.dumps(body).encode()
        self.send_response(s.http_errors.get(path, status))
        for key, value in headers.items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_POST = do_GET


class PortalTests(unittest.TestCase):
    def setUp(self):
        s = self.s = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        s.calls, s.posts, s.errors, s.http_errors = [], [], [], {}
        s.probes, s.cookie = [302, 204], True
        self.origin = f"http://{CONFIG.portal_host}:{s.server_port}"
        s.redirects = {PROBE: self.origin + "/", ENTRY: NAS,
                       NAS: "/tpl/default/login.html?ip=10.1.2.4&nasId=16"}
        s.answers = {CSRF: {"csrf_token": "csrf123"}, STATUS: {"code": 1},
                     CHECK: {"code": 0}, LOGIN: {"code": 0}, REDIAL: {"code": 0}}
        worker = threading.Thread(target=s.serve_forever, args=(0.01,), daemon=True)
        worker.start()
        self.addCleanup(s.server_close)
        self.addCleanup(worker.join)
        self.addCleanup(s.shutdown)
        self.addresses = ("127.0.0.1",)
        self.client = self.make_client(CONFIG, NIC)

    def tearDown(self):
        self.assertEqual(self.s.errors, [])

    def make_client(self, config, adapter):
        def resolve(host, nic, *, timeout):
            self.assertEqual((nic, timeout), (NIC, config.timeout_s))
            return self.addresses if host == config.portal_host else ("127.0.0.1",)

        def connect(host, ip, nic, *, port, timeout):
            self.assertIn(host, (config.portal_host, "probe.test"))
            self.assertEqual((ip, nic, port), ("127.0.0.1", NIC, self.s.server_port))
            return HTTPConnection(ip, port, timeout=timeout)

        return portal.PortalClient(config, adapter, portal_port=self.s.server_port,
                                   probe_host="probe.test", probe_port=self.s.server_port,
                                   resolver=resolve, connection_factory=connect)

    def test_login_session_form_and_verification(self):
        self.assertEqual(self.client.ensure_online().outcome, O.LOGGED_IN)
        self.assertEqual(self.s.calls, [PROBE, ENTRY, NAS, CSRF, STATUS, CHECK, LOGIN, PROBE])
        form = dict(username=CONFIG.username, password=CONFIG.password, userIpv4="10.1.2.4",
                    userMac=NIC.mac, nasId="16", isp="local")
        self.assertEqual(self.s.posts, [(CHECK, form), (LOGIN, form)])
        self.assertNotIn("password", self.s.query)

    def test_captive_redirect_hostname_and_private_gateway(self):
        client = self.make_client(replace(CONFIG, isp="cmcc", time_limit="30"), NIC)
        for origin in (self.origin, "http://172.16.90.162"):
            with self.subTest(origin=origin):
                self.s.probes = [302, 204]
                self.s.redirects[PROBE] = origin + "/?switchip=10.0.0.1&wlanuserip=10.2.3.4&mac=ab&token=bad"
                self.assertEqual(client.ensure_online().outcome, O.LOGGED_IN)
                self.assertEqual(self.s.posts[-1][1], dict(username=CONFIG.username, password=CONFIG.password,
                    userIpv4="10.2.3.4", userMac="ab", switchip="10.0.0.1", nasId="16", isp="cmcc", timeLimit="30"))
                self.assertNotIn("token", self.s.query)

    def test_arbitrary_nonzero_status_is_offline(self):
        for code in (1, 2, -1, "401"):
            with self.subTest(code=code):
                self.s.probes = [302, 204]
                self.s.answers[STATUS] = dict(code=code, msg="用户不存在/未在线", enableDial=True, dialCode="bad")
                self.assertEqual(self.client.ensure_online().outcome, O.LOGGED_IN)
                self.assertNotIn(REDIAL, self.s.calls)

    def test_status_summary_is_read_only_and_scrubbed(self):
        self.s.answers[STATUS] = dict(code=0, token="hidden", online={"ip": NIC.local_ip, "token": "hidden"})
        self.assertEqual(self.client.fetch_status_summary(), {"code": 0, "online": {"ip": NIC.local_ip}})
        self.assertEqual(self.s.posts, [])
        self.assertNotIn("username", self.s.query)
        self.assertNotIn("password", self.s.query)

    def test_204_wins_even_with_dial_error(self):
        self.s.answers[STATUS] = dict(code=0, enableDial=True, dialCode="failed")
        self.s.probes = [204]
        self.assertEqual(self.client.ensure_online().outcome, O.ONLINE)
        self.assertEqual(self.s.calls, [PROBE])

    def test_redial_requires_boolean_enable_and_dial_failure(self):
        self.s.probes = [302]
        for enabled, dial in [(False, "failed"), (1, "failed"), (True, "ok:dialup"), (True, "")]:
            self.s.answers[STATUS] = dict(code=0, enableDial=enabled, dialCode=dial)
            self.assertEqual(self.client.ensure_online().outcome, O.RETRY)
        self.assertFalse(self.s.posts)
        self.s.answers[STATUS]["dialCode"] = "failed"
        self.assertEqual(self.client.ensure_online().outcome, O.REDIALED)
        self.assertEqual([path for path, _ in self.s.posts], [REDIAL])
        self.assertNotIn("password", self.s.posts[0][1])

    def test_stuck_dial_requires_consecutive_negative_probes(self):
        self.s.probes = [302, 302, 204, 302, 302, 302]
        self.s.answers[STATUS] = dict(code=0, enableDial=True, dialCode="")
        self.assertEqual([self.client.ensure_online().outcome for _ in range(6)],
                         [O.RETRY, O.RETRY, O.ONLINE, O.RETRY, O.RETRY, O.REDIALED])
        self.assertEqual(self.s.calls.count(REDIAL), 1)

    def test_login_success_requires_connectivity(self):
        self.s.probes = [302]
        self.assertEqual(self.client.ensure_online().outcome, O.RETRY)
        self.assertEqual(self.s.calls[-1], PROBE)

    def test_authentication_failures(self):
        for endpoint, response, outcome, delay in (
            (LOGIN, dict(code=1, authCode="E20006"), O.COOLDOWN, 300),
            (LOGIN, dict(code=1, userStatus="found_proxy", remainTime="7"), O.COOLDOWN, 420),
            (LOGIN, dict(code=1, userStatus="found_proxy", remainTime=0), O.COOLDOWN, 60),
            (LOGIN, dict(code=2), O.BLOCKED, 0),
            (LOGIN, dict(code=1, msg="Wrong password " + CONFIG.password), O.BLOCKED, 0),
            (CHECK, dict(code=1, msg="密码复杂度不足"), O.BLOCKED, 0),
            (CHECK, dict(code=0, isChangePwd=1), O.BLOCKED, 0),
        ):
            with self.subTest(endpoint=endpoint, outcome=outcome, delay=delay):
                self.s.probes = [302]
                self.s.answers[endpoint] = response
                result = self.client.ensure_online()
                self.assertEqual((result.outcome, result.retry_after), (outcome, delay))
                self.assertEqual(self.s.calls[-1], endpoint)
                self.assertNotIn(CONFIG.password, result.message)
                if delay == 300:
                    self.assertIn("E20006", result.message)

    def test_off_campus_no_credential_submission(self):
        self.s.probes = [302]
        for address in (None, "8.8.8.8", "198.18.0.1", "169.254.1.2", "100.64.0.1", "192.0.2.1"):
            self.addresses = (address,) if address else ()
            self.assertEqual(self.client.ensure_online().outcome, O.OFF_CAMPUS)
        self.assertEqual(set(self.s.calls), {PROBE})
        self.assertFalse(self.s.posts)

    def test_unknown_portal_missing_cookie_token_or_status_code(self):
        self.s.probes = [302]
        for cookie, csrf, status, last in (
            (False, "csrf123", {"code": 1}, CSRF),
            (True, "", {"code": 1}, CSRF),
            (True, "csrf123", {}, STATUS),
        ):
            with self.subTest(cookie=cookie, csrf=csrf, status=status):
                self.s.cookie = cookie
                self.s.answers[CSRF], self.s.answers[STATUS] = {"csrf_token": csrf}, status
                self.assertEqual(self.client.ensure_online().outcome, O.OFF_CAMPUS)
                self.assertEqual(self.s.calls[-1], last)
        self.assertFalse(self.s.posts)

    def test_foreign_redirects_never_followed(self):
        self.s.probes = [302]
        for host in ("other.test", "198.18.0.1", "8.8.8.8"):
            self.s.redirects[PROBE] = f"http://{host}/?mac=fake"
            self.assertEqual(self.client.probe().params, {})
        for host in ("other.test", "172.16.90.162"):
            self.s.redirects[ENTRY] = f"http://{host}/api/r/16"
            self.assertEqual(self.client.ensure_online().outcome, O.OFF_CAMPUS)
        self.assertFalse(self.s.posts)
        self.s.redirects[ENTRY] = NAS
        self.s.redirects[CHECK] = "http://other.test/collect"
        self.assertEqual(self.client.ensure_online().outcome, O.OFF_CAMPUS)
        self.assertEqual(self.s.calls[-1], CHECK)

    def test_transient_errors(self):
        self.s.probes = [302]
        self.s.http_errors[STATUS] = 503
        self.assertEqual(self.client.ensure_online().outcome, O.RETRY)
        with patch.object(self.client, "_resolve", side_effect=TimeoutError):
            self.assertIsNone(self.client.probe().online)
            self.assertEqual(self.client.ensure_online().outcome, O.RETRY)
        self.assertFalse(self.s.posts)

    def test_daemon_reconnects_on_silent_expiry(self):
        self.s.probes = [204, 302, 204, 204]
        with patch.multiple(daemon, get_adapters=lambda: [NIC], PortalClient=self.make_client):
            self.assertEqual(simulate(11), [0.3, 5.3, 10.3])
        self.assertEqual(self.s.calls.count(LOGIN), 1)
        self.assertEqual(self.s.calls.count(PROBE), 4)


def simulate(end, outcomes=None, events=(), versions=None):
    """Advance a virtual monotonic clock to the next timer, network event or stop."""
    now, calls = 0.0, []
    events = iter(events)
    upcoming = next(events, float("inf"))
    versions = versions or {0: CONFIG}
    real_check = daemon._check_network
    results = iter(outcomes or ())

    def wait(delay):
        nonlocal now, upcoming
        if upcoming <= min(now + delay, end):
            now, upcoming = upcoming, next(events, float("inf"))
            return daemon._NETWORK
        now += delay
        return daemon._STOP if now >= end else daemon._TIMEOUT

    def mtime(path):
        return max(t for t in versions if t <= now)

    def load(path):
        cfg = versions[mtime(path)]
        if cfg is None:
            raise ValueError("Invalid config")
        return cfg

    def check(config, clients):
        calls.append(round(now, 3))
        if outcomes is None:
            return real_check(config, clients)
        result = next(results)
        return result if isinstance(result, LoginResult) else LoginResult(result)

    with patch.multiple(daemon, time=Mock(monotonic=lambda: now), load_config=load,
                        config_mtime_ns=mtime, _check_network=check,
                        ensure_wifi_autoconnect=Mock(return_value=())):
        daemon._run_loop(Path("mock.json"), wait, Mock())
    return calls


class DaemonTests(unittest.TestCase):
    def test_backoff_cap_and_success_reset(self):
        results = [O.RETRY] * 8 + [O.ONLINE, O.RETRY, O.ONLINE]
        self.assertEqual(simulate(187, results),
                         [0.3, 1.3, 3.3, 7.3, 15.3, 30.3, 60.3, 120.3, 180.3, 185.3, 186.3])

    def test_network_burst_debounces_and_resets_retries(self):
        self.assertEqual(simulate(6, [O.RETRY] * 5, [4, 4.1, 4.2]), [0.3, 1.3, 3.3, 4.5, 5.5])

    def test_off_campus_poll_and_wake(self):
        self.assertEqual(simulate(65, [O.OFF_CAMPUS] * 3, [62]), [0.3, 60.3, 62.3])

    def test_cooldown_survives_network_events(self):
        results = [LoginResult(O.COOLDOWN, retry_after=300), O.ONLINE]
        self.assertEqual(simulate(301, results, [1, 10, 299]), [0.3, 300.3])

    def test_blocked_until_valid_changed_config(self):
        configs = {0: CONFIG, 2: None, 5: replace(CONFIG, password="updated", poll_interval_s=2)}
        self.assertEqual(simulate(8, [O.BLOCKED, O.ONLINE, O.ONLINE], [1, 2, 4, 5], configs), [0.3, 5.3, 7.3])

    def test_startup_wifi_autoconnect_hook_respects_config_flag(self):
        enabled_mock = Mock(return_value=("WHSXY-5G",))
        with patch.multiple(daemon, time=Mock(monotonic=lambda: 0.0),
                            load_config=lambda path: CONFIG,
                            config_mtime_ns=lambda path: 1,
                            _check_network=lambda cfg, clients: LoginResult(O.ONLINE),
                            ensure_wifi_autoconnect=enabled_mock):
            daemon._run_loop(Path("mock.json"), lambda delay: daemon._STOP, Mock())
        enabled_mock.assert_called_once_with(("whsxy",), connect_if_disconnected=True)

        disabled_mock = Mock(return_value=())
        disabled_cfg = replace(CONFIG, auto_connect_wifi=False)
        with patch.multiple(daemon, time=Mock(monotonic=lambda: 0.0),
                            load_config=lambda path: disabled_cfg,
                            config_mtime_ns=lambda path: 1,
                            _check_network=lambda cfg, clients: LoginResult(O.ONLINE),
                            ensure_wifi_autoconnect=disabled_mock):
            daemon._run_loop(Path("mock.json"), lambda delay: daemon._STOP, Mock())
        disabled_mock.assert_not_called()

    @unittest.skipUnless(os.name == "nt", "Win32 named objects")
    def test_stale_stop_duplicate_instance_and_cross_process_shutdown(self):
        name = "Local\\WbuTest" + uuid4().hex
        ready = threading.Event()
        exits = []

        def check(*args):
            ready.set()
            return LoginResult(O.BLOCKED)

        with patch.multiple(daemon, MUTEX_NAME=name, STOP_EVENT_NAME=name + "Stop", get_logger=Mock(),
                            config_mtime_ns=lambda path: 1, load_config=lambda path: CONFIG,
                            watch_network=lambda wake: nullcontext(), _check_network=check,
                            ensure_wifi_autoconnect=Mock(return_value=())):
            self.assertFalse(daemon.request_stop())
            kernel = daemon._kernel32()
            stale = kernel.CreateEventW(None, True, True, daemon.STOP_EVENT_NAME)
            self.assertTrue(stale)
            worker = threading.Thread(target=lambda: exits.append(daemon.run_daemon()), daemon=True)
            worker.start()
            try:
                self.assertTrue(ready.wait(5), "Daemon did not clear the stale stop signal")
                script = """
import sys
from wbu_autologin import daemon as d
d.MUTEX_NAME, d.STOP_EVENT_NAME = sys.argv[1:]
d.get_logger = None  # A duplicate must exit before starting a second loop.
print(d.is_daemon_running(), d.run_daemon(), d.request_stop())
"""
                child = subprocess.run([sys.executable, "-B", "-c", script, name, name + "Stop"],
                                       cwd=Path(__file__).resolve().parents[1], capture_output=True,
                                       text=True, timeout=10)
                self.assertEqual(child.returncode, 0, child.stderr)
                self.assertEqual(child.stdout.strip(), "True 0 True")
                worker.join(3)
                self.assertEqual(exits, [0])
            finally:
                kernel.SetEvent(stale)
                worker.join(3)
                kernel.CloseHandle(stale)
            self.assertFalse(daemon.is_daemon_running())
            self.assertFalse(daemon.request_stop())
