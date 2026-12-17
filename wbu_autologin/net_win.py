"""Windows physical NIC discovery, IP_UNICAST_IF bound DNS/HTTP, and network change watcher."""

from __future__ import annotations

from contextlib import contextmanager
import ctypes
from ctypes import wintypes
import http.client
import ipaddress
import os
import re
import secrets
import socket
import struct
import subprocess
import threading
import time
from typing import Callable, Iterator

from . import AdapterInfo

__all__ = [
    "IP_UNICAST_IF",
    "BoundHTTPConnection",
    "build_dns_a_query",
    "parse_dns_a_response",
    "is_virtual_adapter",
    "get_adapters",
    "resolve_a",
    "watch_network",
    "parse_wlan_profile_names",
    "ensure_wifi_autoconnect",
]

# Winsock IPPROTO_IP option: force IPv4 egress through a specific interface index (network byte order)
IP_UNICAST_IF = 31

# Win32 GetAdaptersAddresses constants
AF_INET = 2
GAA_FLAG_SKIP_ANYCAST = 0x0002
GAA_FLAG_SKIP_MULTICAST = 0x0004
GAA_FLAG_INCLUDE_GATEWAYS = 0x0080
ERROR_SUCCESS = 0
ERROR_BUFFER_OVERFLOW = 111
ERROR_IO_PENDING = 997
IF_TYPE_ETHERNET_CSMACD = 6
IF_TYPE_IEEE80211 = 71
IF_OPER_STATUS_UP = 1
MAX_ADAPTER_ADDRESS_LENGTH = 8

WAIT_OBJECT_0 = 0x00000000
WAIT_TIMEOUT = 0x00000102
WAIT_FAILED = 0xFFFFFFFF

VIRTUAL_ADAPTER_KEYWORDS = (
    "flclash",
    "clash",
    "mihomo",
    "sing-box",
    "singbox",
    "wintun",
    "tun",
    "tap",
    "zerotier",
    "radmin",
    "tailscale",
    "wireguard",
    "openvpn",
    "vpn",
    "vethernet",
    "hyper-v",
    "vmware",
    "virtualbox",
    "vbox",
    "bluetooth",
    "loopback",
    "teredo",
    "isatap",
    "npcap",
    "hamachi",
    "nordlynx",
    "warp",
    "cloudflare",
    "easytier",
)


class _SOCKADDR_IN(ctypes.Structure):
    _fields_ = [
        ("sin_family", ctypes.c_ushort),
        ("sin_port", ctypes.c_ushort),
        ("sin_addr", ctypes.c_ubyte * 4),
        ("sin_zero", ctypes.c_char * 8),
    ]


class _SOCKET_ADDRESS(ctypes.Structure):
    _fields_ = [
        ("lpSockaddr", ctypes.c_void_p),
        ("iSockaddrLength", ctypes.c_int),
    ]


class _IP_ADAPTER_GENERIC_ADDRESS(ctypes.Structure):
    pass


_IP_ADAPTER_GENERIC_ADDRESS._fields_ = [
    ("Length", wintypes.ULONG),
    ("FlagsOrReserved", wintypes.DWORD),
    ("Next", ctypes.POINTER(_IP_ADAPTER_GENERIC_ADDRESS)),
    ("Address", _SOCKET_ADDRESS),
]


class _IP_ADAPTER_ADDRESSES_LH(ctypes.Structure):
    pass


_IP_ADAPTER_ADDRESSES_LH._fields_ = [
    ("Length", wintypes.ULONG),
    ("IfIndex", wintypes.DWORD),
    ("Next", ctypes.POINTER(_IP_ADAPTER_ADDRESSES_LH)),
    ("AdapterName", ctypes.c_char_p),
    ("FirstUnicastAddress", ctypes.POINTER(_IP_ADAPTER_GENERIC_ADDRESS)),
    ("FirstAnycastAddress", ctypes.c_void_p),
    ("FirstMulticastAddress", ctypes.c_void_p),
    ("FirstDnsServerAddress", ctypes.POINTER(_IP_ADAPTER_GENERIC_ADDRESS)),
    ("DnsSuffix", wintypes.LPWSTR),
    ("Description", wintypes.LPWSTR),
    ("FriendlyName", wintypes.LPWSTR),
    ("PhysicalAddress", ctypes.c_ubyte * MAX_ADAPTER_ADDRESS_LENGTH),
    ("PhysicalAddressLength", wintypes.DWORD),
    ("Flags", wintypes.DWORD),
    ("Mtu", wintypes.DWORD),
    ("IfType", wintypes.DWORD),
    ("OperStatus", ctypes.c_int),
    ("Ipv6IfIndex", wintypes.DWORD),
    ("ZoneIndices", wintypes.DWORD * 16),
    ("FirstPrefix", ctypes.c_void_p),
    ("TransmitLinkSpeed", ctypes.c_uint64),
    ("ReceiveLinkSpeed", ctypes.c_uint64),
    ("FirstWinsServerAddress", ctypes.c_void_p),
    ("FirstGatewayAddress", ctypes.POINTER(_IP_ADAPTER_GENERIC_ADDRESS)),
]


class _OVERLAPPED(ctypes.Structure):
    _fields_ = [
        ("Internal", ctypes.c_size_t),
        ("InternalHigh", ctypes.c_size_t),
        ("Offset", wintypes.DWORD),
        ("OffsetHigh", wintypes.DWORD),
        ("hEvent", wintypes.HANDLE),
    ]


def _extract_ipv4(sock_addr: _SOCKET_ADDRESS) -> str | None:
    if not sock_addr.lpSockaddr or sock_addr.iSockaddrLength < ctypes.sizeof(_SOCKADDR_IN):
        return None
    sa = _SOCKADDR_IN.from_address(sock_addr.lpSockaddr)
    if sa.sin_family != AF_INET:
        return None
    return ".".join(str(b) for b in sa.sin_addr)


def _walk_ipv4_list(head: ctypes.POINTER(_IP_ADAPTER_GENERIC_ADDRESS)) -> list[str]:
    ips: list[str] = []
    seen: set[str] = set()
    curr = head
    while bool(curr):
        node = curr.contents
        ip = _extract_ipv4(node.Address)
        if ip and ip not in seen:
            seen.add(ip)
            ips.append(ip)
        curr = node.Next
    return ips


def _is_usable_local_ipv4(ip_str: str) -> bool:
    try:
        ip = ipaddress.IPv4Address(ip_str)
    except ValueError:
        return False
    if ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast:
        return False
    # Exclude Clash/Mihomo fake-ip / benchmarking CGNAT TUN block 198.18.0.0/15
    if ip in ipaddress.IPv4Network("198.18.0.0/15"):
        return False
    return True


def is_virtual_adapter(friendly_name: str, description: str) -> bool:
    """Return True if adapter name/description matches known virtual/VPN/TUN interfaces."""
    haystack = f"{friendly_name} {description}".lower()
    for kw in VIRTUAL_ADAPTER_KEYWORDS:
        if kw in haystack:
            return True
    return False


def get_adapters() -> list[AdapterInfo]:
    """Enumerate active physical Ethernet/WLAN IPv4 adapters via Win32 GetAdaptersAddresses."""
    if os.name != "nt":
        return []

    iphlpapi = ctypes.WinDLL("iphlpapi", use_last_error=True)
    get_adapters_addresses = iphlpapi.GetAdaptersAddresses
    get_adapters_addresses.argtypes = [
        wintypes.ULONG,
        wintypes.ULONG,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.ULONG),
    ]
    get_adapters_addresses.restype = wintypes.ULONG

    flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_INCLUDE_GATEWAYS
    buf_size = wintypes.ULONG(15360)
    buf = ctypes.create_string_buffer(buf_size.value)

    for _ in range(4):
        rc = get_adapters_addresses(AF_INET, flags, None, buf, ctypes.byref(buf_size))
        if rc == ERROR_SUCCESS:
            break
        if rc == ERROR_BUFFER_OVERFLOW:
            buf = ctypes.create_string_buffer(max(buf_size.value, 15360))
            continue
        raise OSError(rc, f"GetAdaptersAddresses failed with error {rc}")
    else:
        raise OSError(ERROR_BUFFER_OVERFLOW, "GetAdaptersAddresses buffer overflow after retries")

    candidates: list[tuple[int, AdapterInfo]] = []
    ptr = ctypes.cast(buf, ctypes.POINTER(_IP_ADAPTER_ADDRESSES_LH))

    while bool(ptr):
        aa = ptr.contents
        if aa.OperStatus == IF_OPER_STATUS_UP and aa.IfType in (IF_TYPE_ETHERNET_CSMACD, IF_TYPE_IEEE80211):
            friendly = aa.FriendlyName or ""
            desc = aa.Description or ""
            if not is_virtual_adapter(friendly, desc):
                unicast_ips = [ip for ip in _walk_ipv4_list(aa.FirstUnicastAddress) if _is_usable_local_ipv4(ip)]
                if unicast_ips and aa.IfIndex > 0:
                    gateways = [ip for ip in _walk_ipv4_list(aa.FirstGatewayAddress) if ip != "0.0.0.0"]
                    dns_servers = tuple(
                        ip for ip in _walk_ipv4_list(aa.FirstDnsServerAddress)
                        if _is_usable_local_ipv4(ip)
                    )
                    mac_len = min(int(aa.PhysicalAddressLength), MAX_ADAPTER_ADDRESS_LENGTH)
                    mac = ":".join(f"{aa.PhysicalAddress[i]:02x}" for i in range(mac_len)) if mac_len == 6 else ""
                    adapter = AdapterInfo(
                        if_index=int(aa.IfIndex),
                        local_ip=unicast_ips[0],
                        dns_servers=dns_servers,
                        mac=mac,
                        name=friendly or desc,
                    )
                    # Score: prioritize adapters with both gateway and DNS, then Ethernet/WLAN
                    score = 0
                    if gateways:
                        score += 100
                    if dns_servers:
                        score += 50
                    if aa.IfType == IF_TYPE_ETHERNET_CSMACD:
                        score += 10
                    elif aa.IfType == IF_TYPE_IEEE80211:
                        score += 5
                    candidates.append((score, adapter))
        ptr = aa.Next

    candidates.sort(key=lambda item: (-item[0], item[1].if_index))
    return [adapter for _, adapter in candidates]


def _apply_unicast_if(sock: socket.socket, adapter: AdapterInfo) -> None:
    if os.name == "nt" and adapter.if_index > 0:
        sock.setsockopt(socket.IPPROTO_IP, IP_UNICAST_IF, struct.pack("!I", adapter.if_index))


def build_dns_a_query(host: str, *, tx_id: int | None = None) -> tuple[int, bytes]:
    """Build a standard RFC 1035 DNS A-record query packet."""
    clean = host.strip().rstrip(".")
    if not clean:
        raise ValueError("DNS host must not be empty")
    labels = clean.split(".")
    qname_parts: list[bytes] = []
    for label in labels:
        raw = label.encode("idna")
        if not raw or len(raw) > 63:
            raise ValueError(f"Invalid DNS label: {label!r}")
        qname_parts.append(bytes([len(raw)]) + raw)
    qname = b"".join(qname_parts) + b"\x00"

    tid = secrets.randbits(16) if tx_id is None else (tx_id & 0xFFFF)
    header = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    question = qname + struct.pack("!HH", 1, 1)  # TYPE=A, CLASS=IN
    return tid, header + question


def _skip_dns_name(data: bytes, offset: int) -> int:
    length = len(data)
    jumps = 0
    while offset < length:
        tag = data[offset]
        if tag == 0:
            return offset + 1
        if (tag & 0xC0) == 0xC0:
            if offset + 2 > length:
                raise ValueError("Truncated DNS compression pointer")
            return offset + 2
        if tag & 0xC0:
            raise ValueError("Invalid DNS label prefix bits")
        offset += 1 + tag
        jumps += 1
        if jumps > 128:
            raise ValueError("DNS name too long")
    raise ValueError("Truncated DNS name")


def parse_dns_a_response(data: bytes, *, expected_tx_id: int | None = None) -> tuple[tuple[str, ...], bool]:
    """Parse RFC 1035 DNS response and return (ipv4_tuple, truncated_flag).

    NXDOMAIN (rcode=3) or valid response with no A records returns ((), tc).
    Malformed packets or mismatched transaction IDs raise ValueError.
    """
    if len(data) < 12:
        raise ValueError("DNS response shorter than 12-byte header")

    tid, flags, qdcount, ancount, _nscount, _arcount = struct.unpack("!HHHHHH", data[:12])
    if expected_tx_id is not None and tid != (expected_tx_id & 0xFFFF):
        raise ValueError(f"DNS transaction ID mismatch: expected {expected_tx_id:#x}, got {tid:#x}")

    is_response = bool(flags & 0x8000)
    if not is_response:
        raise ValueError("DNS packet is not a response")

    truncated = bool(flags & 0x0200)
    rcode = flags & 0x000F
    if rcode == 3:  # NXDOMAIN
        return (), truncated
    if rcode != 0:
        raise OSError(f"DNS server returned error rcode={rcode}")

    offset = 12
    for _ in range(qdcount):
        offset = _skip_dns_name(data, offset)
        if offset + 4 > len(data):
            raise ValueError("Truncated DNS question section")
        offset += 4

    ips: list[str] = []
    seen: set[str] = set()
    for _ in range(ancount):
        offset = _skip_dns_name(data, offset)
        if offset + 10 > len(data):
            raise ValueError("Truncated DNS answer header")
        rtype, rclass, _ttl, rdlen = struct.unpack("!HHIH", data[offset : offset + 10])
        offset += 10
        if offset + rdlen > len(data):
            raise ValueError("Truncated DNS answer rdata")
        if rtype == 1 and rclass == 1 and rdlen == 4:
            ip = socket.inet_ntoa(data[offset : offset + 4])
            if ip not in seen:
                seen.add(ip)
                ips.append(ip)
        offset += rdlen

    return tuple(ips), truncated


def _query_dns_udp(query: bytes, tx_id: int, dns_ip: str, adapter: AdapterInfo, timeout: float) -> tuple[tuple[str, ...], bool]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        _apply_unicast_if(sock, adapter)
        sock.bind((adapter.local_ip, 0))
        sock.settimeout(timeout)
        sock.sendto(query, (dns_ip, 53))
        data, _ = sock.recvfrom(4096)
        return parse_dns_a_response(data, expected_tx_id=tx_id)
    finally:
        sock.close()


def _query_dns_tcp(query: bytes, tx_id: int, dns_ip: str, adapter: AdapterInfo, timeout: float) -> tuple[str, ...]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        _apply_unicast_if(sock, adapter)
        sock.bind((adapter.local_ip, 0))
        sock.settimeout(timeout)
        sock.connect((dns_ip, 53))
        sock.sendall(struct.pack("!H", len(query)) + query)
        length_buf = _recv_exact(sock, 2)
        msg_len = struct.unpack("!H", length_buf)[0]
        payload = _recv_exact(sock, msg_len)
        ips, _ = parse_dns_a_response(payload, expected_tx_id=tx_id)
        return ips
    finally:
        sock.close()


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < n:
        chunk = sock.recv(n - len(chunks))
        if not chunk:
            raise OSError("Unexpected EOF reading TCP DNS response")
        chunks.extend(chunk)
    return bytes(chunks)


def resolve_a(
    host: str,
    adapter: AdapterInfo,
    *,
    timeout: float = 2.0,
) -> tuple[str, ...]:
    """Resolve IPv4 A records strictly via adapter.dns_servers bound to adapter.if_index.

    If `host` is already an IPv4 literal, returns `(host,)`.
    Raises OSError / TimeoutError if all DNS servers fail to respond.
    Returns `()` on authoritative NXDOMAIN / empty A answer.
    """
    try:
        ipaddress.IPv4Address(host)
        return (host,)
    except ValueError:
        pass

    if not adapter.dns_servers:
        raise OSError(f"Adapter {adapter.name or adapter.if_index} has no IPv4 DNS servers")

    last_err: Exception | None = None
    saw_valid_empty = False
    per_server_timeout = max(0.5, float(timeout))

    for dns_ip in adapter.dns_servers:
        tx_id, query = build_dns_a_query(host)
        try:
            ips, truncated = _query_dns_udp(query, tx_id, dns_ip, adapter, per_server_timeout)
            if truncated:
                ips = _query_dns_tcp(query, tx_id, dns_ip, adapter, per_server_timeout)
            if ips:
                return ips
            saw_valid_empty = True
        except (TimeoutError, OSError, ValueError) as exc:
            last_err = exc
            # Fallback to TCP if UDP failed with a non-timeout error or truncation
            if not isinstance(exc, TimeoutError):
                try:
                    ips = _query_dns_tcp(query, tx_id, dns_ip, adapter, per_server_timeout)
                    if ips:
                        return ips
                    saw_valid_empty = True
                except (TimeoutError, OSError, ValueError) as tcp_exc:
                    last_err = tcp_exc

    if saw_valid_empty:
        return ()
    if last_err is not None:
        raise last_err
    return ()


class BoundHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection bound strictly to a physical adapter and numeric IPv4 target.

    Connects TCP directly to `(ip, port)` using `IP_UNICAST_IF` + `bind((adapter.local_ip, 0))`
    while sending `Host: host` automatically in HTTP requests without invoking system DNS.
    """

    def __init__(
        self,
        host: str,
        ip: str,
        adapter: AdapterInfo,
        *,
        port: int = 80,
        timeout: float = 3.0,
    ) -> None:
        # Validate numeric IPv4 so we never accidentally fall back to system DNS / TUN fake-ip
        ipaddress.IPv4Address(ip)
        self._target_ip = ip
        self._adapter = adapter
        super().__init__(host, port=port, timeout=timeout, source_address=(adapter.local_ip, 0))

    def connect(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            _apply_unicast_if(sock, self._adapter)
            sock.bind((self._adapter.local_ip, 0))
            sock.settimeout(self.timeout)
            sock.connect((self._target_ip, self.port))
            self.sock = sock
        except Exception:
            sock.close()
            raise


@contextmanager
def watch_network(wake: Callable[[], None]) -> Iterator[None]:
    """Watch Windows IPv4 address changes (NotifyAddrChange) and sleep/resume jumps.

    Invokes `wake()` immediately on address changes or wall-clock sleep/resume jumps.
    Properly cancels pending OVERLAPPED notification via CancelIPChangeNotify and
    never closes the handle returned by NotifyAddrChange.
    """
    if os.name != "nt":
        yield
        return

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    iphlpapi = ctypes.WinDLL("iphlpapi", use_last_error=True)

    kernel32.CreateEventW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR]
    kernel32.CreateEventW.restype = wintypes.HANDLE
    kernel32.SetEvent.argtypes = [wintypes.HANDLE]
    kernel32.SetEvent.restype = wintypes.BOOL
    kernel32.ResetEvent.argtypes = [wintypes.HANDLE]
    kernel32.ResetEvent.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    kernel32.WaitForMultipleObjects.argtypes = [
        wintypes.DWORD,
        ctypes.POINTER(wintypes.HANDLE),
        wintypes.BOOL,
        wintypes.DWORD,
    ]
    kernel32.WaitForMultipleObjects.restype = wintypes.DWORD

    iphlpapi.NotifyAddrChange.argtypes = [ctypes.POINTER(wintypes.HANDLE), ctypes.POINTER(_OVERLAPPED)]
    iphlpapi.NotifyAddrChange.restype = wintypes.DWORD
    iphlpapi.CancelIPChangeNotify.argtypes = [ctypes.POINTER(_OVERLAPPED)]
    iphlpapi.CancelIPChangeNotify.restype = wintypes.BOOL

    stop_event = kernel32.CreateEventW(None, True, False, None)
    addr_event = kernel32.CreateEventW(None, True, False, None)
    if not stop_event or not addr_event:
        if stop_event:
            kernel32.CloseHandle(stop_event)
        if addr_event:
            kernel32.CloseHandle(addr_event)
        raise OSError(ctypes.get_last_error(), "CreateEventW failed for network watcher")

    overlapped = _OVERLAPPED()
    overlapped.hEvent = addr_event
    notify_handle = wintypes.HANDLE()
    pending_lock = threading.Lock()
    pending = False

    def _safe_wake() -> None:
        try:
            wake()
        except Exception:
            pass

    def _arm() -> bool:
        nonlocal pending
        kernel32.ResetEvent(addr_event)
        overlapped.Internal = 0
        overlapped.InternalHigh = 0
        overlapped.Offset = 0
        overlapped.OffsetHigh = 0
        overlapped.hEvent = addr_event
        rc = iphlpapi.NotifyAddrChange(ctypes.byref(notify_handle), ctypes.byref(overlapped))
        if rc == ERROR_IO_PENDING:
            with pending_lock:
                pending = True
            return True
        if rc == ERROR_SUCCESS:
            # Completed synchronously; notify and let loop rearm
            _safe_wake()
            return False
        with pending_lock:
            pending = False
        return False

    def _worker() -> None:
        nonlocal pending
        handles = (wintypes.HANDLE * 2)(stop_event, addr_event)
        _arm()
        last_wall = time.time()
        last_mono = time.monotonic()

        while True:
            rc = kernel32.WaitForMultipleObjects(2, handles, False, 1000)
            now_wall = time.time()
            now_mono = time.monotonic()
            wall_elapsed = now_wall - last_wall
            mono_elapsed = now_mono - last_mono
            last_wall = now_wall
            last_mono = now_mono

            if rc == WAIT_OBJECT_0:
                # stop_event signaled
                break

            if rc == WAIT_OBJECT_0 + 1:
                with pending_lock:
                    pending = False
                _safe_wake()
                if not _arm():
                    # Brief pause before retrying arm on transient error
                    if kernel32.WaitForMultipleObjects(1, handles, False, 500) == WAIT_OBJECT_0:
                        break
                    _arm()
                continue

            if rc == WAIT_TIMEOUT:
                # Detect system sleep/hibernate resume (1 s wait stretched well beyond 4 s,
                # or significant wall-vs-monotonic divergence)
                if wall_elapsed > 4.0 or (wall_elapsed - mono_elapsed) > 4.0:
                    _safe_wake()
                with pending_lock:
                    is_armed = pending
                if not is_armed:
                    _arm()
                continue

            if rc == WAIT_FAILED:
                break

    thread = threading.Thread(target=_worker, name="wbu-net-watcher", daemon=True)
    thread.start()
    try:
        yield
    finally:
        kernel32.SetEvent(stop_event)
        with pending_lock:
            should_cancel = pending
        if should_cancel:
            iphlpapi.CancelIPChangeNotify(ctypes.byref(overlapped))
        thread.join(timeout=3.0)
        # Never close notify_handle per Win32 NotifyAddrChange documentation.
        kernel32.CloseHandle(stop_event)
        kernel32.CloseHandle(addr_event)


_CREATE_NO_WINDOW = 0x08000000
_WLAN_PROFILE_LINE_RE = re.compile(
    r"^\s*(?:All User Profile|Current User Profile|所有用户配置文件|当前用户配置文件)\s*[:：]\s*(.+?)\s*$",
    re.IGNORECASE,
)


def _decode_netsh_bytes(data: bytes) -> str:
    if not data:
        return ""
    for enc in ("utf-8", "mbcs", "gbk"):
        try:
            return data.decode(enc)
        except (LookupError, UnicodeDecodeError):
            continue
    return data.decode("utf-8", errors="replace")


def parse_wlan_profile_names(output: str) -> list[str]:
    """Extract saved WLAN profile names from English or Chinese `netsh wlan show profiles` output."""
    profiles: list[str] = []
    seen: set[str] = set()
    for line in output.splitlines():
        match = _WLAN_PROFILE_LINE_RE.match(line)
        if not match:
            continue
        name = match.group(1).strip()
        if name and name not in seen:
            seen.add(name)
            profiles.append(name)
    return profiles


def ensure_wifi_autoconnect(
    prefixes: tuple[str, ...] = ("whsxy",),
    *,
    connect_if_disconnected: bool = False,
) -> tuple[str, ...]:
    """Ensure saved Windows WLAN profiles matching `prefixes` use automatic connection mode.

    Runs silently with CREATE_NO_WINDOW and never interrupts an already-connected adapter.
    When `connect_if_disconnected=True` and no physical adapter is currently active,
    triggers a silent `netsh wlan connect` for the highest-priority matching profile.
    """
    if os.name != "nt":
        return ()

    normalized = tuple(p.strip().lower() for p in prefixes if p and p.strip())
    if not normalized:
        return ()

    try:
        listed = subprocess.run(
            ["netsh", "wlan", "show", "profiles"],
            capture_output=True,
            creationflags=_CREATE_NO_WINDOW,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired):
        return ()

    if listed.returncode != 0:
        return ()

    all_profiles = parse_wlan_profile_names(_decode_netsh_bytes(listed.stdout))
    matched = [
        name for name in all_profiles
        if any(name.lower().startswith(prefix) for prefix in normalized)
    ]
    if not matched:
        return ()

    updated: list[str] = []
    for name in matched:
        try:
            res = subprocess.run(
                ["netsh", "wlan", "set", "profileparameter", f"name={name}", "connectionmode=auto"],
                capture_output=True,
                creationflags=_CREATE_NO_WINDOW,
                timeout=10,
            )
            if res.returncode == 0:
                updated.append(name)
        except (OSError, subprocess.TimeoutExpired):
            continue

    if connect_if_disconnected and updated:
        try:
            if not get_adapters():
                subprocess.run(
                    ["netsh", "wlan", "connect", f"name={updated[0]}"],
                    capture_output=True,
                    creationflags=_CREATE_NO_WINDOW,
                    timeout=10,
                )
        except (OSError, subprocess.TimeoutExpired):
            pass

    return tuple(updated)
