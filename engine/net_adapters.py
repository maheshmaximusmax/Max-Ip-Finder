"""Cross-platform network adapter enumeration, Npcap/libpcap matching, ARP probing & subnet analysis."""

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
from typing import Any

import psutil

IS_WINDOWS = os.name == "nt"
IS_MACOS = sys.platform == "darwin"

_GUID_RE = re.compile(r"\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}")
_MAC_RE = re.compile(r"([0-9A-Fa-f]{1,2}(?:[:-][0-9A-Fa-f]{1,2}){5})")
_PING_RTT_RE = re.compile(r"time[=<]\s*([\d.]+)\s*ms", re.IGNORECASE)


def _is_wifi(name: str, desc: str) -> bool:
    text = f"{name} {desc}".lower()
    return any(k in text for k in ("wi-fi", "wifi", "wireless", "wlan", "802.11", "airport"))


def _is_virtual(name: str, desc: str) -> bool:
    nl = name.lower()
    if IS_MACOS and (
        nl in ("lo0", "gif0", "stf0", "awdl0", "llw0", "ap1", "XHC20".lower())
        or nl.startswith(("utun", "anpi", "bridge", "ipsec", "feth", "pktap"))
    ):
        return True
    text = f"{name} {desc}".lower()
    return any(k in text for k in (
        "virtual", "loopback", "vmware", "virtualbox", "hyper-v", "wsl",
        "tunnel", "wan miniport", "wi-fi direct", "plcsim", "bluetooth", "vethernet",
        "tap-windows", "wintun", "wireguard", "nordlynx", "tailscale", "zerotier",
        "npcap loopback", "docker", "veth",
    ))


def _norm_mac(mac: str | None) -> str:
    """Normalize MAC address with zero-padded octets (handles macOS '8:0:6:...' format)."""
    if not mac:
        return ""
    cleaned = mac.strip().replace("-", ":")
    if len(cleaned) == 12 and ":" not in cleaned:
        try:
            bytes.fromhex(cleaned)
            return ":".join(cleaned[i:i + 2].upper() for i in range(0, 12, 2))
        except ValueError:
            return ""
    parts = cleaned.split(":")
    if len(parts) != 6:
        return ""
    try:
        return ":".join(f"{int(p, 16):02X}" for p in parts)
    except ValueError:
        return ""


def _extract_guid(text: str) -> str:
    m = _GUID_RE.search(text or "")
    return m.group(0).upper() if m else ""


def _windows_adapter_registry_map() -> dict[str, dict[str, str]]:
    """Map Windows adapter friendly names (e.g. 'Ethernet 2') -> {guid, description} via Registry."""
    result: dict[str, dict[str, str]] = {}
    if not IS_WINDOWS:
        return result
    try:
        import winreg
    except ImportError:
        return result

    access = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)
    desc_by_guid: dict[str, str] = {}

    nic_class = r"SYSTEM\CurrentControlSet\Control\Class\{4D36E972-E325-11CE-BFC1-08002BE10318}"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, nic_class, 0, access) as root:
            idx = 0
            while True:
                try:
                    sub = winreg.EnumKey(root, idx)
                    idx += 1
                except OSError:
                    break
                if not sub.isdigit():
                    continue
                try:
                    with winreg.OpenKey(root, sub, 0, access) as sk:
                        cfg_id, _ = winreg.QueryValueEx(sk, "NetCfgInstanceId")
                        drv_desc, _ = winreg.QueryValueEx(sk, "DriverDesc")
                        g = _extract_guid(str(cfg_id))
                        if g and drv_desc:
                            desc_by_guid[g] = str(drv_desc).strip()
                except OSError:
                    continue
    except OSError:
        pass

    net_class = r"SYSTEM\CurrentControlSet\Control\Network\{4D36E972-E325-11CE-BFC1-08002BE10318}"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, net_class, 0, access) as root:
            idx = 0
            while True:
                try:
                    sub = winreg.EnumKey(root, idx)
                    idx += 1
                except OSError:
                    break
                g = _extract_guid(sub)
                if not g:
                    continue
                try:
                    with winreg.OpenKey(root, f"{sub}\\Connection", 0, access) as ck:
                        friendly, _ = winreg.QueryValueEx(ck, "Name")
                        if friendly:
                            result[str(friendly).strip().lower()] = {
                                "guid": g,
                                "friendly": str(friendly).strip(),
                                "description": desc_by_guid.get(g, ""),
                            }
                except OSError:
                    continue
    except OSError:
        pass

    return result


def _macos_hardware_port_map() -> dict[str, str]:
    """Map BSD interface names (e.g. 'en0', 'en5') -> hardware port label via networksetup."""
    mapping: dict[str, str] = {}
    if not IS_MACOS:
        return mapping
    try:
        out = subprocess.run(
            ["networksetup", "-listallhardwareports"],
            capture_output=True,
            text=True,
            timeout=3,
        ).stdout
    except Exception:
        return mapping

    cur_port = ""
    for line in out.splitlines():
        s = line.strip()
        if s.startswith("Hardware Port:"):
            cur_port = s.split(":", 1)[1].strip()
        elif s.startswith("Device:") and cur_port:
            dev = s.split(":", 1)[1].strip()
            mapping[dev] = cur_port
            cur_port = ""
    return mapping


def list_adapters(npcap_devs: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    """Return enriched network adapters list, prioritized for wired Ethernet adapters."""
    stats = psutil.net_if_stats()
    addrs = psutil.net_if_addrs()
    reg_map = _windows_adapter_registry_map() if IS_WINDOWS else {}
    mac_ports = _macos_hardware_port_map() if IS_MACOS else {}

    npcap_list = [d for d in (npcap_devs or []) if not d.get("is_loopback")]
    npcap_by_name: dict[str, dict[str, Any]] = {d["name"]: d for d in npcap_list if d.get("name")}
    npcap_by_guid: dict[str, dict[str, Any]] = {}
    npcap_by_ip: dict[str, dict[str, Any]] = {}
    for d in npcap_list:
        g = _extract_guid(d.get("name", ""))
        if g:
            npcap_by_guid[g] = d
        for ip in d.get("ips", []):
            npcap_by_ip[ip] = d

    adapters: list[dict[str, Any]] = []
    for name, addr_list in addrs.items():
        if name in ("lo", "lo0"):
            continue
        st = stats.get(name)
        is_up = bool(st.isup) if st else False
        speed = int(st.speed) if st else 0
        mac = ""
        ipv4 = ""
        netmask = ""

        for a in addr_list:
            if a.family == psutil.AF_LINK and a.address:
                m = _norm_mac(a.address)
                if m and m != "00:00:00:00:00:00":
                    mac = m
            elif a.family == socket.AF_INET and a.address:
                if not a.address.startswith("127.") and not ipv4:
                    ipv4 = a.address
                    netmask = a.netmask or "255.255.255.0"

        if not mac and not ipv4:
            continue

        reg_info = reg_map.get(name.strip().lower(), {})
        guid = reg_info.get("guid", "")
        reg_desc = reg_info.get("description", "")
        mac_desc = mac_ports.get(name, "")

        # Deterministic match order: exact BSD name (macOS/Linux) -> GUID (Windows) -> IPv4 -> description
        npcap_dev = npcap_by_name.get(name)
        if npcap_dev is None and guid:
            npcap_dev = npcap_by_guid.get(guid)
        if npcap_dev is None and ipv4:
            npcap_dev = npcap_by_ip.get(ipv4)
        if npcap_dev is None and reg_desc:
            ld = reg_desc.lower()
            for d in npcap_list:
                dd = d.get("description", "").lower()
                if dd and (ld in dd or dd in ld):
                    npcap_dev = d
                    break

        desc = (
            mac_desc
            or (npcap_dev["description"] if npcap_dev and npcap_dev.get("description") else "")
            or reg_desc
            or name
        )
        npcap_name = npcap_dev["name"] if npcap_dev else ""

        is_wifi = _is_wifi(name, desc)
        is_virtual = _is_virtual(name, desc)
        if is_virtual and IS_MACOS and not ipv4:
            # Skip idle macOS internal virtual tunnels/awdl/llw interfaces from cluttering dropdown
            continue
        if is_virtual and "loopback" in f"{name} {desc}".lower():
            continue

        cidr = ""
        prefixlen = 24
        if ipv4 and netmask:
            try:
                net = ipaddress.IPv4Network(f"{ipv4}/{netmask}", strict=False)
                cidr = str(net)
                prefixlen = int(net.prefixlen)
            except ValueError:
                cidr = ""

        # On macOS, `service_name` (from networksetup) matches what `sudo networksetup -setmanual` expects
        adapters.append({
            "id": name,
            "name": name,
            "service_name": mac_desc or name,
            "description": desc,
            "guid": guid,
            "mac": mac,
            "ip": ipv4,
            "netmask": netmask,
            "cidr": cidr,
            "prefixlen": prefixlen,
            "is_up": is_up,
            "speed_mbps": speed,
            "is_wifi": is_wifi,
            "is_virtual": is_virtual,
            "kind": "wifi" if is_wifi else ("virtual" if is_virtual else "ethernet"),
            "npcap_name": npcap_name,
            "has_npcap": bool(npcap_name),
        })

    def sort_key(a: dict[str, Any]) -> tuple[int, int, int, int, str]:
        return (
            0 if (a["is_up"] and not a["is_wifi"] and not a["is_virtual"]) else 1,
            0 if a["has_npcap"] else 1,
            0 if a["is_up"] else 1,
            0 if not a["is_virtual"] else 1,
            a["name"].lower(),
        )

    adapters.sort(key=sort_key)
    return adapters


def send_arp_probe(dest_ip: str, src_ip: str = "") -> tuple[str | None, float | None]:
    """Send a native Windows ARP request via iphlpapi.SendARP (no Npcap, no Admin needed)."""
    if not IS_WINDOWS or not dest_ip:
        return (None, None)
    try:
        dest_val = struct.unpack("<I", socket.inet_aton(dest_ip))[0]
        src_val = struct.unpack("<I", socket.inet_aton(src_ip))[0] if src_ip else 0
    except OSError:
        return (None, None)

    mac_buf = (ctypes.c_ubyte * 6)()
    mac_len = ctypes.c_ulong(6)

    t0 = time.monotonic()
    try:
        rc = ctypes.windll.iphlpapi.SendARP(
            ctypes.c_uint32(dest_val),
            ctypes.c_uint32(src_val),
            ctypes.byref(mac_buf),
            ctypes.byref(mac_len),
        )
    except Exception:
        return (None, None)

    if rc != 0 or mac_len.value != 6:
        return (None, None)
    rtt = round((time.monotonic() - t0) * 1000.0, 1)
    mac_str = ":".join(f"{int(b):02X}" for b in mac_buf)
    if mac_str == "00:00:00:00:00:00":
        return (None, None)
    return (mac_str, rtt)


def ping_once_posix(ip: str, timeout_ms: int = 300) -> float | None:
    """Run one fast ICMP ping on macOS/Linux and return RTT in ms (or None)."""
    if IS_WINDOWS or not ip:
        return None
    if IS_MACOS:
        cmd = ["ping", "-c", "1", "-W", str(max(100, timeout_ms)), ip]
    else:
        cmd = ["ping", "-c", "1", "-W", str(max(1, round(timeout_ms / 1000.0))), ip]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=max(1.0, timeout_ms / 1000.0 + 0.6))
        if res.returncode != 0:
            return None
        m = _PING_RTT_RE.search(res.stdout or "")
        return round(float(m.group(1)), 1) if m else 0.0
    except Exception:
        return None


def read_posix_arp_table(interface: str = "") -> dict[str, str]:
    """Parse `arp -an` output into {ip: 'AA:BB:CC:DD:EE:FF'}, optionally scoped to interface."""
    out_map: dict[str, str] = {}
    if IS_WINDOWS:
        return out_map
    try:
        text = subprocess.run(["arp", "-an"], capture_output=True, text=True, timeout=3).stdout
    except Exception:
        return out_map

    for line in text.splitlines():
        if "incomplete" in line.lower():
            continue
        if interface and f" on {interface} " not in f"{line} ":
            continue
        ip_m = re.search(r"\((\d+\.\d+\.\d+\.\d+)\)", line)
        mac_m = _MAC_RE.search(line)
        if not ip_m or not mac_m:
            continue
        norm = _norm_mac(mac_m.group(1))
        if norm and norm != "00:00:00:00:00:00":
            out_map[ip_m.group(1)] = norm
    return out_map


def analyze_subnet_relation(
    device_ip: str,
    selected_adapter: dict[str, Any] | None,
    all_adapters: list[dict[str, Any]],
) -> dict[str, Any]:
    """Check whether device_ip is on selected adapter's subnet and whether another adapter conflicts."""
    result: dict[str, Any] = {
        "same_subnet": False,
        "conflict_adapter": "",
        "conflict_ip": "",
        "suggested_pc_ip": "",
        "suggested_mask": "255.255.255.0",
        "suggested_prefixlen": 24,
        "status": "different_subnet",
    }
    if not device_ip:
        result["status"] = "no_ip"
        return result

    try:
        ip_obj = ipaddress.IPv4Address(device_ip)
    except ValueError:
        result["status"] = "no_ip"
        return result

    if selected_adapter and not selected_adapter.get("ip"):
        result["status"] = "no_pc_ip"
    elif selected_adapter and selected_adapter.get("cidr"):
        try:
            sel_net = ipaddress.IPv4Network(selected_adapter["cidr"], strict=False)
            if ip_obj in sel_net:
                result["same_subnet"] = True
                result["status"] = "ready"
                result["suggested_mask"] = str(sel_net.netmask)
                result["suggested_prefixlen"] = int(sel_net.prefixlen)
        except ValueError:
            pass

    octets = device_ip.split(".")
    if len(octets) == 4:
        last = int(octets[3])
        if device_ip.startswith("169.254.") and not result["same_subnet"]:
            pick = 200 if last != 200 else 201
            result["suggested_pc_ip"] = f"{octets[0]}.{octets[1]}.{octets[2]}.{pick}"
            result["suggested_mask"] = "255.255.0.0"
            result["suggested_prefixlen"] = 16
        else:
            pick = 100 if last != 100 else 101
            result["suggested_pc_ip"] = f"{octets[0]}.{octets[1]}.{octets[2]}.{pick}"
            if not result["same_subnet"]:
                result["suggested_mask"] = "255.255.255.0"
                result["suggested_prefixlen"] = 24

    sel_id = selected_adapter.get("id") if selected_adapter else ""
    for ad in all_adapters:
        if ad.get("id") == sel_id or not ad.get("is_up") or not ad.get("cidr"):
            continue
        try:
            other_net = ipaddress.IPv4Network(ad["cidr"], strict=False)
            if ip_obj in other_net:
                result["conflict_adapter"] = ad["name"]
                result["conflict_ip"] = ad["ip"]
                result["status"] = "conflict"
                break
        except ValueError:
            continue

    return result
