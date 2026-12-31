"""Lightweight offline device enrichment: gateway/DNS, NetBIOS, mDNS, SSDP/UPnP, PTR, banners & TTL OS hint."""

from __future__ import annotations

import ctypes
import ipaddress
import os
import re
import socket
import struct
import subprocess
import sys
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from html import unescape
from typing import Any

IS_WINDOWS = os.name == "nt"
IS_MACOS = sys.platform == "darwin"

_IPV4_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
_TTL_RE = re.compile(r"\bttl[=:]\s*(\d{1,3})\b", re.IGNORECASE)
_RTT_RE = re.compile(r"time[=<]\s*([\d.]+)\s*ms", re.IGNORECASE)
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


def _is_safe_lan_ip(ip_str: str) -> bool:
    """Allow enrichment traffic only to private, link-local, or CGNAT IPv4 addresses."""
    try:
        ip = ipaddress.IPv4Address(ip_str)
    except ValueError:
        return False
    if ip.is_loopback or ip.is_multicast or ip.is_unspecified:
        return False
    return bool(ip.is_private or ip.is_link_local)


def _clean_text(val: str, max_len: int = 96) -> str:
    txt = unescape(val or "")
    txt = re.sub(r"[\x00-\x1f\x7f]+", " ", txt)
    txt = re.sub(r"\s+", " ", txt).strip()
    return txt[:max_len]


def classify_ttl(ttl: int | None) -> str:
    """Infer coarse OS / TCP stack family from observed IPv4 TTL."""
    if ttl is None or ttl <= 0 or ttl > 255:
        return ""
    if ttl <= 64:
        return "Linux / macOS / Android / RTOS"
    if ttl <= 128:
        return "Windows"
    return "Router / Switch / Embedded"


def get_network_context(adapter_name: str = "", adapter_ip: str = "") -> dict[str, list[str]]:
    """Detect IPv4 default gateways and DNS servers for the active adapter."""
    gateways: list[str] = []
    dns_servers: list[str] = []

    def _add_unique(target: list[str], ip: str) -> None:
        try:
            obj = ipaddress.IPv4Address(ip)
        except ValueError:
            return
        if obj.is_unspecified or obj.is_multicast or obj.is_loopback:
            return
        s = str(obj)
        if s not in target:
            target.append(s)

    if IS_WINDOWS:
        # Locale-independent IPv4 default route table
        try:
            out = subprocess.run(
                ["route", "print", "-4", "0.0.0.0"],
                capture_output=True,
                text=True,
                timeout=2.5,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            ).stdout
            for line in out.splitlines():
                parts = line.split()
                if len(parts) >= 4 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0":
                    gw, iface_ip = parts[2], parts[3]
                    if not adapter_ip or iface_ip == adapter_ip:
                        _add_unique(gateways, gw)
        except Exception:
            pass

        if adapter_name:
            try:
                out = subprocess.run(
                    ["netsh", "interface", "ipv4", "show", "dnsservers", f"name={adapter_name}"],
                    capture_output=True,
                    text=True,
                    timeout=2.5,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                ).stdout
                for m in _IPV4_RE.findall(out):
                    _add_unique(dns_servers, m)
            except Exception:
                pass
    elif IS_MACOS:
        try:
            out = subprocess.run(["route", "-n", "get", "default"], capture_output=True, text=True, timeout=2.5).stdout
            for line in out.splitlines():
                if line.strip().startswith("gateway:"):
                    _add_unique(gateways, line.split(":", 1)[1].strip())
        except Exception:
            pass
        try:
            out = subprocess.run(["scutil", "--dns"], capture_output=True, text=True, timeout=2.5).stdout
            for line in out.splitlines():
                s = line.strip()
                if s.startswith("nameserver["):
                    _add_unique(dns_servers, s.split(":", 1)[1].strip())
        except Exception:
            pass
    else:
        try:
            with open("/proc/net/route", "r", encoding="utf-8") as fh:
                for line in fh.readlines()[1:]:
                    parts = line.split()
                    if len(parts) >= 3 and parts[1] == "00000000":
                        if not adapter_name or parts[0] == adapter_name:
                            gw_hex = parts[2]
                            if len(gw_hex) == 8:
                                gw = socket.inet_ntoa(bytes.fromhex(gw_hex)[::-1])
                                _add_unique(gateways, gw)
        except Exception:
            pass
        try:
            with open("/etc/resolv.conf", "r", encoding="utf-8") as fh:
                for line in fh:
                    s = line.strip()
                    if s.startswith("nameserver"):
                        parts = s.split()
                        if len(parts) >= 2:
                            _add_unique(dns_servers, parts[1])
        except Exception:
            pass

    return {"gateways": gateways, "dns_servers": dns_servers}


# ---- DNS wire helpers (shared by Reverse DNS PTR and mDNS) ----

def _decode_dns_name(buf: bytes, offset: int) -> tuple[str, int]:
    """Decode DNS wire name with strict bounds and compression-pointer loop guards."""
    labels: list[str] = []
    cur = offset
    next_offset = offset
    jumped = False
    hops = 0
    length = len(buf)

    while cur < length and hops < 32:
        hops += 1
        b = buf[cur]
        if b == 0:
            if not jumped:
                next_offset = cur + 1
            break
        if (b & 0xC0) == 0xC0:
            if cur + 1 >= length:
                return ("", length)
            ptr = ((b & 0x3F) << 8) | buf[cur + 1]
            if not jumped:
                next_offset = cur + 2
                jumped = True
            cur = ptr
            continue
        if (b & 0xC0) != 0:
            return ("", length)
        cur += 1
        if cur + b > length:
            return ("", length)
        try:
            labels.append(buf[cur:cur + b].decode("utf-8", errors="ignore"))
        except Exception:
            return ("", length)
        cur += b
    else:
        return ("", length)

    return (".".join(x for x in labels if x), next_offset)


def _encode_dns_name(name: str) -> bytes:
    out = bytearray()
    for part in name.strip(".").split("."):
        enc = part.encode("utf-8", errors="ignore")[:63]
        if not enc:
            continue
        out.append(len(enc))
        out.extend(enc)
    out.append(0)
    return bytes(out)


def parse_dns_ptr_response(data: bytes) -> str:
    """Extract first PTR hostname from a DNS wire response."""
    if len(data) < 12:
        return ""
    _txid, flags, qdcount, ancount, _nsc, _arc = struct.unpack("!HHHHHH", data[:12])
    if not (flags & 0x8000) or (flags & 0x000F) != 0 or ancount == 0:
        return ""
    off = 12
    for _ in range(min(qdcount, 8)):
        _, off = _decode_dns_name(data, off)
        off += 4
        if off > len(data):
            return ""
    for _ in range(min(ancount, 16)):
        _, off = _decode_dns_name(data, off)
        if off + 10 > len(data):
            break
        rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", data[off:off + 10])
        off += 10
        if off + rdlen > len(data):
            break
        if rtype == 12:
            host, _ = _decode_dns_name(data, off)
            clean = _clean_text(host.rstrip("."), 80)
            if clean:
                return clean
        off += rdlen
    return ""


def query_reverse_dns(ip: str, dns_servers: list[str] | None = None, timeout: float = 0.35) -> str:
    """Non-blocking UDP PTR lookup against LAN DNS servers (never stalls OS threads)."""
    if not _is_safe_lan_ip(ip) or not dns_servers:
        return ""
    rev = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
    txid = struct.pack("!H", (sum(ord(c) for c in ip) * 37) & 0xFFFF)
    query = txid + struct.pack("!HHHHH", 0x0100, 1, 0, 0, 0) + _encode_dns_name(rev) + struct.pack("!HH", 12, 1)

    for server in dns_servers[:2]:
        if not _is_safe_lan_ip(server):
            continue
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        try:
            sock.sendto(query, (server, 53))
            data, _ = sock.recvfrom(2048)
            name = parse_dns_ptr_response(data)
            if name:
                return name
        except OSError:
            continue
        finally:
            try:
                sock.close()
            except OSError:
                pass
    return ""


# ---- NetBIOS NBSTAT (UDP 137) ----

def build_netbios_nbstat_query() -> bytes:
    """RFC 1002 NBSTAT wildcard query ('*' padded to 16 bytes, first-level encoded)."""
    raw_name = b"*" + b"\x00" * 15
    encoded = bytearray([32])
    for byte in raw_name:
        encoded.append(ord("A") + ((byte >> 4) & 0x0F))
        encoded.append(ord("A") + (byte & 0x0F))
    encoded.append(0)
    return struct.pack("!HHHHHH", 0x4D58, 0x0000, 1, 0, 0, 0) + bytes(encoded) + struct.pack("!HH", 0x0021, 0x0001)


def parse_netbios_nbstat_response(data: bytes) -> dict[str, str]:
    """Parse NetBIOS NBSTAT reply into {hostname, workgroup} safely."""
    if len(data) < 57:
        return {}
    # Header (12) + Question (34 + 4) = 50; Answer Name can be pointer (2 bytes) or full label (34 bytes)
    off = 12
    _, off = _decode_dns_name(data, off)
    off += 4  # QTYPE + QCLASS
    if off >= len(data):
        return {}
    _, off = _decode_dns_name(data, off)
    if off + 11 > len(data):
        return {}
    rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", data[off:off + 10])
    off += 10
    if rtype != 0x0021 or rdlen < 1 or off + rdlen > len(data):
        return {}
    num_names = data[off]
    off += 1
    hostname = ""
    workgroup = ""
    for _ in range(min(num_names, 32)):
        if off + 18 > len(data):
            break
        raw_entry = data[off:off + 15]
        suffix = data[off + 15]
        flags = struct.unpack("!H", data[off + 16:off + 18])[0]
        off += 18
        name = _clean_text(raw_entry.decode("ascii", errors="ignore"), 32)
        if not name or name.startswith("__"):
            continue
        is_group = bool(flags & 0x8000)
        if not is_group and suffix in (0x00, 0x20) and not hostname:
            hostname = name
        elif is_group and suffix == 0x00 and not workgroup:
            workgroup = name
    out: dict[str, str] = {}
    if hostname:
        out["hostname"] = hostname
    if workgroup:
        out["workgroup"] = workgroup
    return out


def query_netbios_nbstat(ip: str, timeout: float = 0.35) -> dict[str, str]:
    if not _is_safe_lan_ip(ip):
        return {}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(build_netbios_nbstat_query(), (ip, 137))
        data, _ = sock.recvfrom(2048)
        return parse_netbios_nbstat_response(data)
    except OSError:
        return {}
    finally:
        try:
            sock.close()
        except OSError:
            pass


# ---- mDNS (UDP 5353) ----

def _build_mdns_ptr_query(service: str) -> bytes:
    return struct.pack("!HHHHHH", 0, 0, 1, 0, 0, 0) + _encode_dns_name(service) + struct.pack("!HH", 12, 0x8001)


def parse_mdns_response(data: bytes) -> dict[str, Any]:
    """Parse mDNS packet for A records (hostname) and TXT hints (model/ty/md)."""
    if len(data) < 12:
        return {}
    _txid, flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", data[:12])
    if not (flags & 0x8000):
        return {}
    off = 12
    for _ in range(min(qdcount, 16)):
        _, off = _decode_dns_name(data, off)
        off += 4
        if off > len(data):
            return {}

    hostnames: list[str] = []
    ips: list[str] = []
    txt_meta: dict[str, str] = {}
    total_rr = min(ancount + nscount + arcount, 48)
    for _ in range(total_rr):
        name, off = _decode_dns_name(data, off)
        if off + 10 > len(data):
            break
        rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", data[off:off + 10])
        off += 10
        if off + rdlen > len(data):
            break
        rdata = data[off:off + rdlen]
        if rtype == 1 and rdlen == 4:  # A
            ip_s = socket.inet_ntoa(rdata)
            if _is_safe_lan_ip(ip_s) and ip_s not in ips:
                ips.append(ip_s)
            clean_h = _clean_text(name.rstrip("."), 80)
            if clean_h and clean_h not in hostnames:
                hostnames.append(clean_h)
        elif rtype == 16 and rdlen > 0:  # TXT
            t = 0
            while t < rdlen:
                slen = rdata[t]
                t += 1
                if t + slen > rdlen:
                    break
                kv = rdata[t:t + slen].decode("utf-8", errors="ignore")
                t += slen
                if "=" in kv:
                    k, v = kv.split("=", 1)
                    kl = k.strip().lower()
                    if kl in ("model", "md", "ty", "product", "note"):
                        cv = _clean_text(v, 64)
                        if cv and kl not in txt_meta:
                            txt_meta[kl] = cv
        elif rtype == 33 and rdlen > 6:  # SRV
            target, _ = _decode_dns_name(data, off + 6)
            clean_h = _clean_text(target.rstrip("."), 80)
            if clean_h and clean_h not in hostnames:
                hostnames.append(clean_h)
        off += rdlen

    if not hostnames and not txt_meta:
        return {}
    return {"ips": ips, "hostname": hostnames[0] if hostnames else "", "txt": txt_meta}


def discover_mdns_hosts(adapter_ip: str = "", listen_sec: float = 0.65) -> dict[str, dict[str, str]]:
    """Send lightweight multicast DNS queries and map replying IPv4 -> {hostname, model}."""
    results: dict[str, dict[str, str]] = {}
    services = (
        "_services._dns-sd._udp.local",
        "_http._tcp.local",
        "_workstation._tcp.local",
        "_smb._tcp.local",
        "_ipp._tcp.local",
        "_ssh._tcp.local",
        "_device-info._tcp.local",
    )
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(0.08)
    try:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
        if adapter_ip:
            try:
                sock.bind((adapter_ip, 0))
            except OSError:
                pass
        for svc in services:
            try:
                sock.sendto(_build_mdns_ptr_query(svc), ("224.0.0.251", 5353))
            except OSError:
                continue

        t_end = time.monotonic() + listen_sec
        while time.monotonic() < t_end:
            try:
                data, (rip, _rp) = sock.recvfrom(4096)
            except (socket.timeout, OSError):
                continue
            parsed = parse_mdns_response(data)
            if not parsed:
                continue
            target_ip = parsed["ips"][0] if parsed.get("ips") else rip
            if not _is_safe_lan_ip(target_ip):
                continue
            entry = results.setdefault(target_ip, {})
            if parsed.get("hostname") and not entry.get("hostname"):
                entry["hostname"] = parsed["hostname"]
            txt = parsed.get("txt") or {}
            model = txt.get("model") or txt.get("md") or txt.get("ty") or txt.get("product") or ""
            if model and not entry.get("model"):
                entry["model"] = model
    finally:
        try:
            sock.close()
        except OSError:
            pass
    return results


# ---- SSDP / UPnP (UDP 1900) ----

def parse_ssdp_headers(raw_text: str) -> dict[str, str]:
    headers: dict[str, str] = {}
    for line in (raw_text or "").splitlines()[1:]:
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        kl = k.strip().lower()
        if kl in ("location", "server", "st", "usn"):
            headers[kl] = v.strip()
    return headers


def parse_upnp_description_xml(xml_text: str) -> dict[str, str]:
    """Extract safe friendly device fields from UPnP XML without invoking full XML entity expansion."""
    out: dict[str, str] = {}
    tag_map = (
        ("friendlyName", "friendly_name"),
        ("manufacturer", "manufacturer"),
        ("modelName", "model_name"),
        ("modelNumber", "model_number"),
        ("serialNumber", "serial"),
    )
    for tag, key in tag_map:
        m = re.search(rf"<{tag}[^>]*>([^<]{{1,160}})</{tag}>", xml_text, re.IGNORECASE)
        if m:
            val = _clean_text(m.group(1), 80)
            if val:
                out[key] = val
    return out


def _fetch_ssdp_xml(location: str, timeout: float = 0.55) -> dict[str, str]:
    if not location.lower().startswith("http://"):
        return {}
    # Strictly block non-LAN URLs and redirects to external hosts
    host_m = re.match(r"^http://(\d+\.\d+\.\d+\.\d+)(?::\d+)?(?:/|$)", location, re.IGNORECASE)
    if not host_m or not _is_safe_lan_ip(host_m.group(1)):
        return {}
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        req = urllib.request.Request(location, headers={"User-Agent": "MaxIpFinder/1.1"})
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read(16384).decode("utf-8", errors="ignore")
            return parse_upnp_description_xml(raw)
    except Exception:
        return {}


def discover_ssdp_upnp(adapter_ip: str = "", listen_sec: float = 0.7) -> dict[str, dict[str, str]]:
    """Send SSDP M-SEARCH and safely fetch LAN-only UPnP XML metadata."""
    results: dict[str, dict[str, str]] = {}
    locations: dict[str, str] = {}
    msg = (
        "M-SEARCH * HTTP/1.1\r\n"
        "HOST: 239.255.255.250:1900\r\n"
        'MAN: "ssdp:discover"\r\n'
        "MX: 1\r\n"
        "ST: ssdp:all\r\n"
        "\r\n"
    ).encode("ascii")

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(0.08)
    try:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
        if adapter_ip:
            try:
                sock.bind((adapter_ip, 0))
            except OSError:
                pass
        try:
            sock.sendto(msg, ("239.255.255.250", 1900))
        except OSError:
            return {}

        t_end = time.monotonic() + listen_sec
        while time.monotonic() < t_end:
            try:
                data, (rip, _rp) = sock.recvfrom(4096)
            except (socket.timeout, OSError):
                continue
            if not _is_safe_lan_ip(rip) or rip == adapter_ip:
                continue
            hdrs = parse_ssdp_headers(data.decode("utf-8", errors="ignore"))
            entry = results.setdefault(rip, {})
            if hdrs.get("server") and not entry.get("server_banner"):
                entry["server_banner"] = _clean_text(hdrs["server"], 80)
            if hdrs.get("location") and rip not in locations:
                locations[rip] = hdrs["location"]
    finally:
        try:
            sock.close()
        except OSError:
            pass

    if locations:
        def fetch(item: tuple[str, str]) -> tuple[str, dict[str, str]]:
            return (item[0], _fetch_ssdp_xml(item[1]))

        with ThreadPoolExecutor(max_workers=min(8, len(locations))) as ex:
            for ip, info in ex.map(fetch, list(locations.items())[:16]):
                if info:
                    results.setdefault(ip, {}).update(info)
    return results


# ---- HTTP & SSH Banner Grabbing ----

def parse_http_response_meta(raw_bytes: bytes) -> dict[str, str]:
    """Extract Server header and <title> from raw HTTP response bytes."""
    text = raw_bytes.decode("utf-8", errors="ignore")
    parts = re.split(r"\r?\n\r?\n", text, maxsplit=1)
    head = parts[0] if parts else ""
    body = parts[1] if len(parts) > 1 else ""
    out: dict[str, str] = {}
    for line in head.splitlines()[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            if k.strip().lower() == "server":
                srv = _clean_text(v, 80)
                if srv:
                    out["server_banner"] = srv
                break
    m = _TITLE_RE.search(body)
    if m:
        title = _clean_text(m.group(1), 88)
        if title:
            out["http_title"] = title
    return out


def probe_http_banner(ip: str, port: int = 80, timeout: float = 0.45) -> dict[str, str]:
    if not _is_safe_lan_ip(ip) or port not in (80, 8080):
        return {}
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((ip, port))
        req = f"GET / HTTP/1.0\r\nHost: {ip}\r\nUser-Agent: MaxIpFinder/1.1\r\nConnection: close\r\n\r\n".encode("ascii")
        sock.sendall(req)
        chunks = bytearray()
        while len(chunks) < 8192:
            chunk = sock.recv(2048)
            if not chunk:
                break
            chunks.extend(chunk)
        meta = parse_http_response_meta(bytes(chunks))
        meta["http_open_port"] = str(port)
        return meta
    except OSError:
        return {}
    finally:
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        except OSError:
            pass
        try:
            sock.close()
        except OSError:
            pass


def probe_ssh_banner(ip: str, port: int = 22, timeout: float = 0.4) -> str:
    if not _is_safe_lan_ip(ip):
        return ""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((ip, port))
        data = sock.recv(256)
        first = data.decode("ascii", errors="ignore").splitlines()[0] if data else ""
        return _clean_text(first, 80) if first.upper().startswith("SSH-") else ""
    except (OSError, IndexError):
        return ""
    finally:
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        except OSError:
            pass
        try:
            sock.close()
        except OSError:
            pass


# ---- Ping with TTL (Windows IcmpSendEcho ctypes / POSIX ping) ----

class _IP_OPTION_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("Ttl", ctypes.c_ubyte),
        ("Tos", ctypes.c_ubyte),
        ("Flags", ctypes.c_ubyte),
        ("OptionsSize", ctypes.c_ubyte),
        ("OptionsData", ctypes.c_void_p),
    ]


class _ICMP_ECHO_REPLY(ctypes.Structure):
    _fields_ = [
        ("Address", ctypes.c_uint32),
        ("Status", ctypes.c_uint32),
        ("RoundTripTime", ctypes.c_uint32),
        ("DataSize", ctypes.c_uint16),
        ("Reserved", ctypes.c_uint16),
        ("Data", ctypes.c_void_p),
        ("Options", _IP_OPTION_INFORMATION),
    ]


def ping_with_ttl(ip: str, timeout_ms: int = 350) -> tuple[float | None, int | None]:
    """Return (rtt_ms, ttl) using native Windows IcmpSendEcho or POSIX ping."""
    if not ip:
        return (None, None)

    if IS_WINDOWS:
        # Fast zero-subprocess native ICMP call (fallback to ping.exe if blocked)
        try:
            iphlp = ctypes.windll.iphlpapi
            iphlp.IcmpCreateFile.restype = ctypes.c_void_p
            iphlp.IcmpCloseHandle.argtypes = [ctypes.c_void_p]
            iphlp.IcmpSendEcho.argtypes = [
                ctypes.c_void_p,
                ctypes.c_uint32,
                ctypes.c_char_p,
                ctypes.c_uint16,
                ctypes.c_void_p,
                ctypes.c_void_p,
                ctypes.c_uint32,
                ctypes.c_uint32,
            ]
            iphlp.IcmpSendEcho.restype = ctypes.c_uint32
            handle = iphlp.IcmpCreateFile()
            if handle and handle != ctypes.c_void_p(-1).value:
                try:
                    dest = struct.unpack("<I", socket.inet_aton(ip))[0]
                    send_data = b"MAXIPFND"
                    reply_buf = ctypes.create_string_buffer(256)
                    count = iphlp.IcmpSendEcho(
                        handle,
                        ctypes.c_uint32(dest),
                        send_data,
                        len(send_data),
                        None,
                        reply_buf,
                        len(reply_buf),
                        ctypes.c_uint32(max(100, timeout_ms)),
                    )
                    if count > 0:
                        reply = _ICMP_ECHO_REPLY.from_buffer_copy(reply_buf)
                        if reply.Status == 0:
                            ttl_val = int(reply.Options.Ttl) if 0 < reply.Options.Ttl <= 255 else None
                            return (round(float(reply.RoundTripTime), 1), ttl_val)
                finally:
                    iphlp.IcmpCloseHandle(handle)
        except Exception:
            pass
        # Subprocess fallback (some environments return 0 on IcmpSendEcho without privileges)
        try:
            res = subprocess.run(
                ["ping", "-n", "1", "-w", str(max(100, timeout_ms)), ip],
                capture_output=True,
                text=True,
                timeout=max(1.0, timeout_ms / 1000.0 + 0.6),
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            if res.returncode == 0 and res.stdout:
                rtt_m = _RTT_RE.search(res.stdout)
                ttl_m = _TTL_RE.search(res.stdout)
                rtt = round(float(rtt_m.group(1)), 1) if rtt_m else 0.0
                ttl = int(ttl_m.group(1)) if ttl_m else None
                return (rtt, ttl)
        except Exception:
            pass
        return (None, None)

    cmd = (
        ["ping", "-c", "1", "-W", str(max(100, timeout_ms)), ip]
        if IS_MACOS
        else ["ping", "-c", "1", "-W", str(max(1, round(timeout_ms / 1000.0))), ip]
    )
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=max(1.0, timeout_ms / 1000.0 + 0.6))
        if res.returncode != 0:
            return (None, None)
        rtt_m = _RTT_RE.search(res.stdout or "")
        ttl_m = _TTL_RE.search(res.stdout or "")
        rtt = round(float(rtt_m.group(1)), 1) if rtt_m else 0.0
        ttl = int(ttl_m.group(1)) if ttl_m else None
        return (rtt, ttl)
    except Exception:
        return (None, None)


def enrich_device_quick(
    ip: str,
    dns_servers: list[str] | None = None,
    need_ping: bool = True,
    known_ports: list[int] | None = None,
) -> dict[str, Any]:
    """Run fast non-intrusive per-device enrichment (PTR, NetBIOS, Ping+TTL, HTTP/SSH banners)."""
    if not _is_safe_lan_ip(ip):
        return {}
    out: dict[str, Any] = {}
    ports_set = set(known_ports) if known_ports is not None else None
    discovered_ports: list[int] = []

    if need_ping:
        rtt, ttl = ping_with_ttl(ip, timeout_ms=320)
        if rtt is not None:
            out["ping_ms"] = rtt
        if ttl is not None:
            out["ttl"] = ttl
            out["os_hint"] = classify_ttl(ttl)

    ptr = query_reverse_dns(ip, dns_servers=dns_servers, timeout=0.32)
    if ptr:
        out["hostname"] = ptr

    nb = query_netbios_nbstat(ip, timeout=0.32)
    if nb.get("hostname"):
        out["netbios_name"] = nb["hostname"]
        if not out.get("hostname"):
            out["hostname"] = nb["hostname"]
    if nb.get("workgroup"):
        out["workgroup"] = nb["workgroup"]

    # Quick HTTP/SSH banner probe (None = unknown ports; empty set = scanned & none open)
    for http_port in (80, 8080):
        if ports_set is not None and http_port not in ports_set:
            continue
        meta = probe_http_banner(ip, port=http_port, timeout=0.32)
        if meta:
            discovered_ports.append(http_port)
            if meta.get("http_title") and not out.get("http_title"):
                out["http_title"] = meta["http_title"]
            if meta.get("server_banner") and not out.get("server_banner"):
                out["server_banner"] = meta["server_banner"]
            break

    if ports_set is None or 22 in ports_set:
        ssh_b = probe_ssh_banner(ip, port=22, timeout=0.28)
        if ssh_b:
            discovered_ports.append(22)
            out["ssh_banner"] = ssh_b

    if discovered_ports:
        out["discovered_ports"] = sorted(set(discovered_ports))
    return out
