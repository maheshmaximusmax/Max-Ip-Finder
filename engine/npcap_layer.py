"""Cross-platform ctypes wrapper around Npcap (Windows wpcap.dll) / libpcap (macOS/Linux).

Handles missing Npcap, Admin/root-restricted BPF/Npcap access, and driver-stopped states
without bundling or redistributing any Npcap files.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import os
import socket
import sys
import threading
from typing import Any

IS_WINDOWS = os.name == "nt"
IS_MACOS = sys.platform == "darwin"

NPCAP_DIRS = [
    r"C:\Windows\System32\Npcap",
    r"C:\Windows\SysWOW64\Npcap",
]

PCAP_IF_LOOPBACK = 0x00000001


# Darwin/BSD struct sockaddr has leading sa_len (1 byte) + sa_family (1 byte),
# whereas Windows has sa_family (2 bytes). Using the wrong layout breaks IPv4 parsing.
if IS_WINDOWS:
    class _sockaddr(ctypes.Structure):
        _fields_ = [("sa_family", ctypes.c_ushort), ("sa_data", ctypes.c_ubyte * 14)]

    class _timeval(ctypes.Structure):
        _fields_ = [("tv_sec", ctypes.c_long), ("tv_usec", ctypes.c_long)]
else:
    class _sockaddr(ctypes.Structure):
        _fields_ = [
            ("sa_len", ctypes.c_ubyte),
            ("sa_family", ctypes.c_ubyte),
            ("sa_data", ctypes.c_ubyte * 14),
        ]

    class _timeval(ctypes.Structure):
        _fields_ = [("tv_sec", ctypes.c_long), ("tv_usec", ctypes.c_int)]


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


class _pcap_pkthdr(ctypes.Structure):
    _fields_ = [
        ("ts", _timeval),
        ("caplen", ctypes.c_uint),
        ("len", ctypes.c_uint),
    ]


class _bpf_program(ctypes.Structure):
    _fields_ = [
        ("bf_len", ctypes.c_uint),
        ("bf_insns", ctypes.c_void_p),
    ]


_wpcap = None
_wpcap_error = ""
_load_lock = threading.Lock()


def is_admin() -> bool:
    """Return True if the current process holds Administrator (Windows) or root (macOS/Linux)."""
    if IS_WINDOWS:
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    try:
        return os.geteuid() == 0
    except AttributeError:
        return False


def is_npcap_installed() -> bool:
    """Return True if Npcap (Windows) or built-in libpcap (macOS/Linux) is present."""
    if IS_WINDOWS:
        for d in NPCAP_DIRS:
            if os.path.isfile(os.path.join(d, "wpcap.dll")):
                return True
        return os.path.isfile(r"C:\Program Files\Npcap\npcap.sys")
    if IS_MACOS:
        return os.path.isfile("/usr/lib/libpcap.dylib") or bool(ctypes.util.find_library("pcap"))
    return bool(ctypes.util.find_library("pcap"))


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
    # Optional BPF kernel filter APIs (dramatically boosts speed & stops ring-buffer drops on busy LAN/Wi-Fi)
    for fn in ("pcap_compile", "pcap_setfilter", "pcap_freecode"):
        if hasattr(lib, fn):
            if fn == "pcap_compile":
                lib.pcap_compile.argtypes = [
                    ctypes.c_void_p, ctypes.POINTER(_bpf_program),
                    ctypes.c_char_p, ctypes.c_int, ctypes.c_uint32,
                ]
                lib.pcap_compile.restype = ctypes.c_int
            elif fn == "pcap_setfilter":
                lib.pcap_setfilter.argtypes = [ctypes.c_void_p, ctypes.POINTER(_bpf_program)]
                lib.pcap_setfilter.restype = ctypes.c_int
            elif fn == "pcap_freecode":
                lib.pcap_freecode.argtypes = [ctypes.POINTER(_bpf_program)]
                lib.pcap_freecode.restype = None


def load_wpcap() -> Any:
    """Load wpcap.dll (Windows) or libpcap (macOS/Linux) lazily and safely."""
    global _wpcap, _wpcap_error
    if _wpcap is not None:
        return _wpcap
    with _load_lock:
        if _wpcap is not None:
            return _wpcap

        candidates: list[str] = []
        if IS_WINDOWS:
            for d in NPCAP_DIRS:
                dll_path = os.path.join(d, "wpcap.dll")
                if os.path.isfile(dll_path):
                    try:
                        os.add_dll_directory(d)
                    except (OSError, AttributeError):
                        pass
                    candidates.append(dll_path)
            candidates.append("wpcap.dll")
        elif IS_MACOS:
            candidates.append("/usr/lib/libpcap.dylib")
            found = ctypes.util.find_library("pcap")
            if found and found not in candidates:
                candidates.append(found)
        else:
            found = ctypes.util.find_library("pcap")
            if found:
                candidates.append(found)
            candidates.extend(["libpcap.so.0.8", "libpcap.so"])

        last_err = ""
        for path in candidates:
            try:
                lib = ctypes.CDLL(path)
                _configure_lib(lib)
                _wpcap = lib
                _wpcap_error = ""
                return _wpcap
            except OSError as exc:
                last_err = str(exc)

        _wpcap_error = (
            f"Npcap not installed ({last_err})"
            if IS_WINDOWS
            else f"libpcap unavailable ({last_err})"
        )
        return None


def _extract_ipv4(sa_ptr: Any) -> str | None:
    if not sa_ptr:
        return None
    sa = sa_ptr.contents
    if sa.sa_family == socket.AF_INET:
        return socket.inet_ntoa(bytes(sa.sa_data[2:6]))
    return None


def list_npcap_devices() -> list[dict[str, Any]]:
    """Enumerate libpcap / Npcap capture devices (returns empty list if unavailable)."""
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
            is_loopback = (
                bool(flags & PCAP_IF_LOOPBACK)
                or name in ("lo", "lo0")
                or ("loopback" in name.lower())
                or ("loopback" in desc.lower())
            )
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


def _can_open_bpf_macos() -> bool:
    """Quickly check whether /dev/bpf0 is readable/writable (True when root or ChmodBPF)."""
    if not IS_MACOS:
        return True
    if is_admin():
        return True
    for idx in range(4):
        path = f"/dev/bpf{idx}"
        if os.path.exists(path):
            return os.access(path, os.R_OK | os.W_OK)
    return False


def npcap_status(npcap_devs: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Return structured status of Layer 2 capture driver (Npcap on Windows, libpcap on macOS)."""
    installed = is_npcap_installed()
    lib = load_wpcap()
    available = lib is not None
    admin = is_admin()
    devs = npcap_devs if npcap_devs is not None else (list_npcap_devices() if available else [])
    physical = [d for d in devs if not d.get("is_loopback")]
    physical_count = len(physical)
    bpf_ok = _can_open_bpf_macos() if IS_MACOS else True

    ready = available and physical_count > 0 and bpf_ok
    restricted = available and not admin and (physical_count == 0 or not bpf_ok)
    driver_issue = available and physical_count == 0 and admin

    if IS_MACOS:
        if ready:
            mode_label = "Layer 2 Ready (libpcap)"
            detail = f"{physical_count} capture interface(s) available via macOS libpcap for cross-subnet discovery."
        elif restricted:
            mode_label = "Admin Required for Layer 2"
            detail = (
                "macOS built-in libpcap requires Administrator privileges to open /dev/bpf* "
                "(unless Wireshark ChmodBPF is installed). Restart as Administrator for cross-subnet "
                "scanning, or continue with same-subnet standard discovery."
            )
        else:
            mode_label = "Standard Mode (No libpcap)"
            detail = _wpcap_error or "Same-subnet discovery works without extra installs."
    else:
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
        "backend": "libpcap" if not IS_WINDOWS else "npcap",
        "mode_label": mode_label,
        "detail": detail,
        "error": _wpcap_error,
    }


class PcapSession:
    """Context-managed live Layer 2 capture & injection session."""

    def __init__(
        self,
        device_name: str,
        snaplen: int = 65536,
        promisc: int = 1,
        timeout_ms: int = 20,
        bpf_filter: str = "",
    ):
        self.device_name = device_name
        self.snaplen = snaplen
        self.promisc = promisc
        self.timeout_ms = timeout_ms
        self.bpf_filter = bpf_filter
        self._lib = load_wpcap()
        if self._lib is None:
            raise RuntimeError(_wpcap_error or "Packet capture library is not available")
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
            raise RuntimeError(f"Failed to open capture interface: {msg or 'Permission denied (try Administrator)'}")
        self._handle = handle
        if self.bpf_filter and hasattr(self._lib, "pcap_compile") and hasattr(self._lib, "pcap_setfilter"):
            prog = _bpf_program()
            try:
                if self._lib.pcap_compile(self._handle, ctypes.byref(prog), self.bpf_filter.encode("ascii"), 1, 0xFFFFFFFF) == 0:
                    try:
                        self._lib.pcap_setfilter(self._handle, ctypes.byref(prog))
                    finally:
                        if hasattr(self._lib, "pcap_freecode"):
                            self._lib.pcap_freecode(ctypes.byref(prog))
            except Exception:
                pass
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
