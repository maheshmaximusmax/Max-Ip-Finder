"""Network adapter enumeration, GUID-accurate Npcap matching, SendARP, and subnet analysis."""

from __future__ import annotations

import ctypes
import ipaddress
import os
import re
import socket
import struct
import time
from typing import Any

import psutil

_GUID_RE = re.compile(r"\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}")


def _is_wifi(name: str, desc: str) -> bool:
    text = f"{name} {desc}".lower()
    return any(k in text for k in ("wi-fi", "wifi", "wireless", "wlan", "802.11"))


def _is_virtual(name: str, desc: str) -> bool:
    text = f"{name} {desc}".lower()
    return any(k in text for k in (
        "virtual", "loopback", "vmware", "virtualbox", "hyper-v", "wsl",
        "tunnel", "wan miniport", "wi-fi direct", "plcsim", "bluetooth", "vethernet",
        "tap-windows", "wintun", "wireguard", "nordlynx", "tailscale", "zerotier",
        "npcap loopback",
    ))


def _norm_mac(mac: str | None) -> str:
    if not mac:
        return ""
    cleaned = mac.strip().replace("-", ":").upper()
    if len(cleaned) == 12 and ":" not in cleaned:
        cleaned = ":".join(cleaned[i:i + 2] for i in range(0, 12, 2))
    return cleaned


def _extract_guid(text: str) -> str:
    m = _GUID_RE.search(text or "")
    return m.group(0).upper() if m else ""


def _windows_adapter_registry_map() -> dict[str, dict[str, str]]:
    """Map Windows adapter friendly names (e.g. 'Ethernet 2') -> {guid, description} via Registry.

    100% struct-safe across 32/64-bit Windows and works even when an adapter has no IPv4 address.
    """
    result: dict[str, dict[str, str]] = {}
    if os.name != "nt":
        return result
    try:
        import winreg
    except ImportError:
        return result

    net_class = r"SYSTEM\CurrentControlSet\Control\Network\{4D36E972-E325-11CE-BFC1-08002BE10318}"
    desc_by_guid: dict[str, str] = {}
    access = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)

    # Adapter class descriptions live under {4D36E972-...}\0001..NNNN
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

    # Friendly names live under Control\Network\{4D36E972-...}\{GUID}\Connection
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


def list_adapters(npcap_devs: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    """Return enriched network adapters list, prioritized for wired Ethernet PLC adapters."""
    stats = psutil.net_if_stats()
    addrs = psutil.net_if_addrs()
    reg_map = _windows_adapter_registry_map()

    npcap_list = [d for d in (npcap_devs or []) if not d.get("is_loopback")]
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

        # Deterministic match order: GUID -> IPv4 -> description match
        npcap_dev = npcap_by_guid.get(guid) if guid else None
        if npcap_dev is None and ipv4:
            npcap_dev = npcap_by_ip.get(ipv4)
        if npcap_dev is None and reg_desc:
            ld = reg_desc.lower()
            for d in npcap_list:
                dd = d.get("description", "").lower()
                if dd and (ld in dd or dd in ld):
                    npcap_dev = d
                    break

        desc = (npcap_dev["description"] if npcap_dev and npcap_dev.get("description") else "") or reg_desc or name
        npcap_name = npcap_dev["name"] if npcap_dev else ""

        is_wifi = _is_wifi(name, desc)
        is_virtual = _is_virtual(name, desc)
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

        adapters.append({
            "id": name,
            "name": name,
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

    # Rank: active wired Ethernet with Npcap first, then active wired, then active Wi-Fi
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
    """Send a native Windows ARP request via iphlpapi.SendARP (no Npcap, no Admin needed).

    Returns (mac_str, rtt_ms) on success, or (None, None) if unreachable/unsupported.
    """
    if os.name != "nt" or not dest_ip:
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

    # Suggest a safe static IP on the device's subnet (matching /16 for APIPA, /24 otherwise)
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

    # Check if ANOTHER active adapter (especially Wi-Fi) overlaps this IP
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
