"""Pure-Python ctypes wrapper around Npcap's wpcap.dll for Layer 2 PLC discovery.

Handles missing Npcap, Admin-only restricted Npcap, and driver-stopped states cleanly
without bundling or redistributing any Npcap files.
"""

from __future__ import annotations

import ctypes
import os
import socket
import threading
from typing import Any

NPCAP_DIRS = [
    r"C:\Windows\System32\Npcap",
    r"C:\Windows\SysWOW64\Npcap",
]

PCAP_IF_LOOPBACK = 0x00000001


class _sockaddr(ctypes.Structure):
    _fields_ = [("sa_family", ctypes.c_ushort), ("sa_data", ctypes.c_ubyte * 14)]


class _pcap_addr(ctypes.Structure):
    pass


_pcap_addr._fields_ = [
    ("next", ctypes.POINTER(_pcap_addr)),
    ("addr", ctypes.POINTER(_sockaddr)),
    ("netmask", ctypes.POINTER(_sockaddr)),
    ("broadaddr", ctypes.POINTER(_sockaddr)),
    ("dstaddr", ctypes.POINTER(_sockaddr)),
]


class _pcap_if(ctypes.Structure):
    pass


_pcap_if._fields_ = [
    ("next", ctypes.POINTER(_pcap_if)),
    ("name", ctypes.c_char_p),
    ("description", ctypes.c_char_p),
    ("addresses", ctypes.POINTER(_pcap_addr)),
    ("flags", ctypes.c_uint),
]


class _timeval(ctypes.Structure):
    _fields_ = [("tv_sec", ctypes.c_long), ("tv_usec", ctypes.c_long)]


class _pcap_pkthdr(ctypes.Structure):
    _fields_ = [
        ("ts", _timeval),
        ("caplen", ctypes.c_uint),
        ("len", ctypes.c_uint),
    ]


_wpcap = None
_wpcap_error = ""
_load_lock = threading.Lock()


def is_admin() -> bool:
    """Return True if the current Windows process holds Administrator privileges."""
    if os.name != "nt":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def is_npcap_installed() -> bool:
    """Return True if Npcap DLLs appear installed on this machine."""
    for d in NPCAP_DIRS:
        if os.path.isfile(os.path.join(d, "wpcap.dll")):
            return True
    if os.path.isfile(r"C:\Program Files\Npcap\npcap.sys"):
        return True
    return False


def _configure_lib(lib: Any) -> None:
    lib.pcap_findalldevs.argtypes = [ctypes.POINTER(ctypes.POINTER(_pcap_if)), ctypes.c_char_p]
    lib.pcap_findalldevs.restype = ctypes.c_int
    lib.pcap_freealldevs.argtypes = [ctypes.POINTER(_pcap_if)]
    lib.pcap_freealldevs.restype = None
    lib.pcap_open_live.argtypes = [
        ctypes.c_char_p, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_char_p,
    ]
    lib.pcap_open_live.restype = ctypes.c_void_p
    lib.pcap_close.argtypes = [ctypes.c_void_p]
    lib.pcap_close.restype = None
    lib.pcap_setnonblock.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_char_p]
    lib.pcap_setnonblock.restype = ctypes.c_int
    lib.pcap_next_ex.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.POINTER(_pcap_pkthdr)),
        ctypes.POINTER(ctypes.POINTER(ctypes.c_ubyte)),
    ]
    lib.pcap_next_ex.restype = ctypes.c_int
    lib.pcap_sendpacket.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int]
    lib.pcap_sendpacket.restype = ctypes.c_int
    lib.pcap_geterr.argtypes = [ctypes.c_void_p]
    lib.pcap_geterr.restype = ctypes.c_char_p


def load_wpcap() -> Any:
    """Load wpcap.dll lazily and safely. Returns CDLL or None."""
    global _wpcap, _wpcap_error
    if _wpcap is not None:
        return _wpcap
    with _load_lock:
        if _wpcap is not None:
            return _wpcap
        for d in NPCAP_DIRS:
            dll_path = os.path.join(d, "wpcap.dll")
            if os.path.isfile(dll_path):
                try:
                    os.add_dll_directory(d)
                except (OSError, AttributeError):
                    pass
                try:
                    lib = ctypes.CDLL(dll_path)
                    _configure_lib(lib)
                    _wpcap = lib
                    _wpcap_error = ""
                    return _wpcap
                except OSError as exc:
                    _wpcap_error = str(exc)
                    return None
        try:
            lib = ctypes.CDLL("wpcap.dll")
            _configure_lib(lib)
            _wpcap = lib
            _wpcap_error = ""
            return _wpcap
        except OSError as exc:
            _wpcap_error = f"Npcap not installed ({exc})"
            return None


def _extract_ipv4(sa_ptr: Any) -> str | None:
    if not sa_ptr:
        return None
    sa = sa_ptr.contents
    if sa.sa_family == socket.AF_INET:
        return socket.inet_ntoa(bytes(sa.sa_data[2:6]))
    return None


def list_npcap_devices() -> list[dict[str, Any]]:
    """Enumerate Npcap capture devices (returns empty list if unavailable)."""
    lib = load_wpcap()
    if lib is None:
        return []
    alldevs = ctypes.POINTER(_pcap_if)()
    errbuf = ctypes.create_string_buffer(256)
    try:
        rc = lib.pcap_findalldevs(ctypes.byref(alldevs), errbuf)
    except OSError:
        return []
    if rc != 0:
        return []

    devices: list[dict[str, Any]] = []
    try:
        cur = alldevs
        while cur:
            d = cur.contents
            name = d.name.decode("utf-8", errors="replace") if d.name else ""
            desc = d.description.decode("utf-8", errors="replace") if d.description else ""
            flags = int(d.flags)
            is_loopback = bool(flags & PCAP_IF_LOOPBACK) or ("loopback" in name.lower()) or ("loopback" in desc.lower())
            ips: list[str] = []
            a = d.addresses
            while a:
                ip = _extract_ipv4(a.contents.addr)
                if ip:
                    ips.append(ip)
                a = a.contents.next
            devices.append({
                "name": name,
                "description": desc,
                "ips": ips,
                "flags": flags,
                "is_loopback": is_loopback,
            })
            cur = d.next
    finally:
        lib.pcap_freealldevs(alldevs)
    return devices


def npcap_status(npcap_devs: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Return structured status of the Npcap Layer 2 driver and privileges."""
    installed = is_npcap_installed()
    lib = load_wpcap()
    available = lib is not None
    admin = is_admin()
    devs = npcap_devs if npcap_devs is not None else (list_npcap_devices() if available else [])
    physical = [d for d in devs if not d.get("is_loopback")]
    physical_count = len(physical)
    ready = available and physical_count > 0
    restricted = available and physical_count == 0 and not admin
    driver_issue = available and physical_count == 0 and admin

    if ready:
        mode_label = "Layer 2 Ready (Npcap)"
        detail = f"{physical_count} capture adapter(s) available for cross-subnet discovery."
    elif restricted:
        mode_label = "Admin Required for Layer 2"
        detail = (
            "Npcap is installed, likely with 'Restrict access to Administrators only'. "
            "Restart Max Ip Finder as Administrator for cross-subnet scanning, or continue "
            "using same-subnet standard discovery."
        )
    elif driver_issue:
        mode_label = "Npcap Found — No Capture Devices"
        detail = (
            "Npcap loaded, but returned no physical network adapters. "
            "Reinstall or repair Npcap (with WinPcap API-compatible mode) if cross-subnet scanning is needed."
        )
    elif installed and not available:
        mode_label = "Npcap Load Failed"
        detail = _wpcap_error or "Npcap appears installed but wpcap.dll could not be loaded."
    else:
        mode_label = "Standard Mode (No Npcap)"
        detail = (
            "Same-subnet discovery (EtherNet/IP, Mitsubishi SLMP, Beckhoff ADS, ARP & port check) "
            "works without extra installs. Install Npcap to scan PLCs on different subnets or with no IP."
        )

    return {
        "installed": installed,
        "available": available,
        "ready": ready,
        "restricted": restricted,
        "driver_issue": driver_issue,
        "physical_count": physical_count,
        "is_admin": admin,
        "mode_label": mode_label,
        "detail": detail,
        "error": _wpcap_error,
    }


class PcapSession:
    """Context-managed live Layer 2 capture & injection session."""

    def __init__(self, device_name: str, snaplen: int = 65536, promisc: int = 1, timeout_ms: int = 50):
        self.device_name = device_name
        self.snaplen = snaplen
        self.promisc = promisc
        self.timeout_ms = timeout_ms
        self._lib = load_wpcap()
        if self._lib is None:
            raise RuntimeError(_wpcap_error or "Npcap is not available")
        self._handle = None
        self._hdr = ctypes.POINTER(_pcap_pkthdr)()
        self._data = ctypes.POINTER(ctypes.c_ubyte)()

    def __enter__(self) -> "PcapSession":
        errbuf = ctypes.create_string_buffer(256)
        handle = self._lib.pcap_open_live(
            self.device_name.encode("utf-8"),
            self.snaplen,
            self.promisc,
            self.timeout_ms,
            errbuf,
        )
        if not handle:
            msg = errbuf.value.decode("utf-8", errors="replace").strip()
            raise RuntimeError(f"Failed to open capture adapter: {msg or 'Access denied or adapter unavailable'}")
        self._handle = handle
        self._lib.pcap_setnonblock(self._handle, 1, errbuf)
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def close(self) -> None:
        if self._handle and self._lib:
            try:
                self._lib.pcap_close(self._handle)
            finally:
                self._handle = None

    def send(self, frame: bytes) -> bool:
        if not self._handle or not frame:
            return False
        try:
            return self._lib.pcap_sendpacket(self._handle, frame, len(frame)) == 0
        except OSError:
            return False

    def recv(self) -> bytes | None:
        if not self._handle:
            return None
        try:
            res = self._lib.pcap_next_ex(self._handle, ctypes.byref(self._hdr), ctypes.byref(self._data))
        except OSError:
            return None
        if res == 1 and self._hdr and self._data:
            n = int(self._hdr.contents.caplen)
            if 0 < n <= 65536:
                return ctypes.string_at(self._data, n)
        return None
