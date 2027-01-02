"""Thread-safe multi-protocol PLC / Drive / DCS scanner, verifier & persistent notes."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
import struct
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
from typing import Any

from . import get_user_data_dir
from .enrich import (
    classify_ttl,
    discover_mdns_hosts,
    discover_ssdp_upnp,
    enrich_device_quick,
    get_network_context,
    probe_http_banner,
    probe_ssh_banner,
)
from .net_adapters import (
    IS_WINDOWS,
    analyze_subnet_relation,
    list_adapters,
    ping_once_posix,
    read_posix_arp_table,
    send_arp_probe,
)
from .npcap_layer import PcapSession, list_npcap_devices, npcap_status
from .oui_db import (
    COMMON_192_168_SUBNETS,
    COMMON_OTHER_SUBNETS,
    INDUSTRIAL_TCP_PORTS,
    classify_mac_type,
    infer_category,
    lookup_mac_vendor,
    port_label,
)
from .protocols import (
    BROADCAST_MAC,
    build_arp_reply,
    build_arp_request,
    build_beckhoff_ads_discovery_payload,
    build_enip_list_identity_payload,
    build_icmp_echo,
    build_profinet_dcp_identify_all,
    build_slmp_node_search_payloads,
    build_tcp_segment,
    build_udp_frame,
    mac_to_bytes,
    parse_beckhoff_ads,
    parse_enip_list_identity,
    parse_frame,
    parse_slmp_response,
)

# Kernel BPF filter drops bulk HTTPS/TCP video noise BEFORE it reaches Python,
# stopping Npcap ring-buffer overflows on busy Wi-Fi / factory Ethernet networks.
DISCOVERY_BPF_FILTER = (
    "(arp or ether proto 0x8892 or ether proto 0x88cc "
    "or udp port 44818 or udp port 48899 or udp port 45237 or udp port 5006 or udp port 5560 "
    "or udp port 67 or udp port 68 or udp port 53 or icmp) "
    "or (vlan and (arp or ether proto 0x8892 or ether proto 0x88cc))"
)


def parse_custom_targets(spec: str) -> list[str]:
    """Parse CIDR blocks, IP ranges (a-b, allowing spaces around '-'), or single IPs."""
    ips: list[str] = []
    seen: set[str] = set()
    # Normalize spaces around hyphens so "192.168.1.1 - 192.168.1.50" parses cleanly
    normalized = re.sub(r"\s*-\s*", "-", spec.strip())
    tokens = [t.strip() for t in re.split(r"[,\s;]+", normalized) if t.strip()]
    for tok in tokens:
        if "/" in tok:
            net = ipaddress.IPv4Network(tok, strict=False)
            if net.num_addresses > 65536:
                raise ValueError(f"Range {tok} is larger than /16 (65,536 addresses). Please narrow it.")
            hosts = [str(h) for h in net.hosts()] if net.num_addresses > 2 else [str(h) for h in net]
            for h in hosts:
                if h not in seen:
                    seen.add(h)
                    ips.append(h)
        elif "-" in tok:
            left, right = tok.split("-", 1)
            left_s, right_s = left.strip(), right.strip()
            if not left_s or not right_s:
                raise ValueError(f"Incomplete IP range: {tok}")
            start = ipaddress.IPv4Address(left_s)
            if "." in right_s:
                end = ipaddress.IPv4Address(right_s)
            else:
                parts = left_s.split(".")
                if not right_s.isdigit():
                    raise ValueError(f"Invalid range end '{right_s}' in {tok}")
                end_octet = int(right_s)
                if not (0 <= end_octet <= 255):
                    raise ValueError(f"End octet out of range (0-255): {tok}")
                end = ipaddress.IPv4Address(".".join(parts[:3] + [str(end_octet)]))
            if int(end) < int(start):
                start, end = end, start
            if int(end) - int(start) > 65536:
                raise ValueError(f"Range {tok} exceeds 65,536 addresses.")
            for val in range(int(start), int(end) + 1):
                h = str(ipaddress.IPv4Address(val))
                if h not in seen:
                    seen.add(h)
                    ips.append(h)
        else:
            ip = str(ipaddress.IPv4Address(tok))
            if ip not in seen:
                seen.add(ip)
                ips.append(ip)
    return ips


def _pick_sender_ip_for_target(
    target_ip: str,
    adapter_ip: str = "",
    adapter_cidr: str = "",
    known_ips: set[str] | None = None,
) -> str:
    """Pick a safe sender IP in the target's subnet, avoiding gateways and known live hosts."""
    try:
        target_obj = ipaddress.IPv4Address(target_ip)
    except ValueError:
        return "0.0.0.0"

    if adapter_ip and adapter_cidr:
        try:
            net = ipaddress.IPv4Network(adapter_cidr, strict=False)
            if target_obj in net:
                return adapter_ip
        except ValueError:
            pass

    parts = target_ip.split(".")
    if len(parts) != 4:
        return "0.0.0.0"
    used = known_ips or set()
    # Avoid .1, .253, .254 (common PLCs, routers, Moxa switches) and pick from .249 downward
    for cand in (249, 248, 247, 246, 245, 251, 252, 253):
        candidate_ip = f"{parts[0]}.{parts[1]}.{parts[2]}.{cand}"
        if candidate_ip != target_ip and candidate_ip not in used:
            return candidate_ip
    return f"{parts[0]}.{parts[1]}.{parts[2]}.244"


def _now_iso() -> str:
    return datetime.now().strftime("%H:%M:%S")


def _notes_file() -> Path:
    return get_user_data_dir() / "notes.json"


def _load_notes() -> dict[str, str]:
    path = _notes_file()
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return {str(k): str(v)[:300] for k, v in data.items()}
    except Exception:
        pass
    return {}


def _save_notes(notes: dict[str, str]) -> None:
    path = _notes_file()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(notes, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, path)
    except Exception:
        pass


def _close_socket_rst(sock: socket.socket) -> None:
    """Send TCP RST on close so PLC connection slots are released immediately."""
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    except OSError:
        pass
    try:
        sock.close()
    except OSError:
        pass


class ScanController:
    """Manages active scans, passive watching, non-intrusive device probing, and notes."""

    def __init__(self, notes_enabled: bool = True) -> None:
        self._lock = threading.Lock()
        self._verify_lock = threading.Lock()
        self._notes_enabled = notes_enabled
        self._notes: dict[str, str] = _load_notes() if notes_enabled else {}
        self._devices: dict[str, dict[str, Any]] = {}
        self._running = False
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._verify_stop = threading.Event()
        self._verify_thread: threading.Thread | None = None
        self._verifying_all = False
        self._verifying_done = 0
        self._verifying_total = 0
        self._verifying_key = ""
        self._mode = "idle"
        self._phase = "Ready"
        self._progress = 0.0
        self._current_target = ""
        self._packets_sent = 0
        self._packets_recv = 0
        self._error = ""
        self._notice = ""
        self._selected_adapter_id = ""
        self._last_seen_frame: dict[tuple[str, str, str], float] = {}
        self._started_at: float | None = None
        self._finished_at: float | None = None

    def get_adapters(self) -> dict[str, Any]:
        npcap_devs = list_npcap_devices()
        adapters = list_adapters(npcap_devs)
        return {
            "npcap": npcap_status(npcap_devs),
            "adapters": adapters,
        }

    def _find_adapter(self, adapter_id: str) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
        npcap_devs = list_npcap_devices()
        adapters = list_adapters(npcap_devs)
        chosen = None
        for a in adapters:
            if a["id"] == adapter_id:
                chosen = a
                break
        if chosen is None and adapters:
            chosen = adapters[0]
        return chosen, adapters

    def _known_ips_locked(self) -> set[str]:
        return {d["ip"] for d in self._devices.values() if d.get("ip")}

    def _upsert_device(
        self,
        mac: str,
        ip: str,
        source: str,
        extra: dict[str, Any] | None = None,
        selected_adapter: dict[str, Any] | None = None,
        all_adapters: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        norm_mac = mac.upper().replace("-", ":") if mac else ""
        now = _now_iso()

        with self._lock:
            mac_vendor, mac_cat, is_ind = lookup_mac_vendor(norm_mac)
            rec: dict[str, Any] | None = None
            target_key = norm_mac if norm_mac else f"IP:{ip}"

            # Prevent duplicates: merge IP-only and MAC-keyed records for the same device
            if norm_mac:
                rec = self._devices.get(norm_mac)
                ip_only_key = f"IP:{ip}" if ip else ""
                orphan = self._devices.pop(ip_only_key, None) if ip_only_key else None
                if rec is None and orphan is not None:
                    rec = orphan
                    rec["key"] = norm_mac
                    rec["mac"] = norm_mac
                    rec["mac_vendor"] = mac_vendor
                    rec["mac_type"] = classify_mac_type(norm_mac)
                    if not rec.get("is_industrial_oui") and is_ind:
                        rec["vendor"] = mac_vendor
                        rec["is_industrial_oui"] = True
                    if not rec.get("note") and norm_mac in self._notes:
                        rec["note"] = self._notes[norm_mac]
                    self._devices[norm_mac] = rec
                elif rec is not None and orphan is not None:
                    for src in orphan.get("sources", []):
                        if src not in rec["sources"]:
                            rec["sources"].append(src)
                    for f in (
                        "station_name", "device_type", "serial", "revision", "ams_net_id", "product_name", "note",
                        "hostname", "netbios_name", "workgroup", "mdns_name", "manufacturer", "model_name",
                        "friendly_name", "http_title", "server_banner", "ssh_banner", "os_hint",
                    ):
                        if orphan.get(f) and not rec.get(f):
                            rec[f] = orphan[f]
                    if orphan.get("ttl") and not rec.get("ttl"):
                        rec["ttl"] = orphan["ttl"]
                    for role in orphan.get("roles", []):
                        if role not in rec.setdefault("roles", []):
                            rec["roles"].append(role)
                    if orphan.get("is_industrial_oui") and not rec.get("is_industrial_oui"):
                        rec["vendor"] = orphan["vendor"]
                        rec["is_industrial_oui"] = True
                    if orphan.get("open_ports"):
                        merged_ports = sorted(set(rec["open_ports"]) | set(orphan["open_ports"]))
                        rec["open_ports"] = merged_ports
                        rec["port_labels"] = [{"port": p, "label": port_label(p)[0], "category": port_label(p)[1]} for p in merged_ports]
            elif ip:
                # If a MAC-keyed record already owns this IP, update it instead of spawning an IP: duplicate
                for existing_dev in self._devices.values():
                    if existing_dev.get("ip") == ip:
                        rec = existing_dev
                        target_key = existing_dev["key"]
                        break
                if rec is None:
                    rec = self._devices.get(target_key)

            if rec is None:
                rec = {
                    "key": target_key,
                    "mac": norm_mac,
                    "mac_type": classify_mac_type(norm_mac),
                    "ip": ip,
                    "netmask": "",
                    "gateway": "",
                    "vendor": mac_vendor,
                    "mac_vendor": mac_vendor,
                    "is_industrial_oui": is_ind,
                    "category": mac_cat,
                    "station_name": "",
                    "product_name": "",
                    "device_type": "",
                    "serial": "",
                    "revision": "",
                    "ams_net_id": "",
                    "hostname": "",
                    "netbios_name": "",
                    "workgroup": "",
                    "mdns_name": "",
                    "manufacturer": "",
                    "model_name": "",
                    "friendly_name": "",
                    "http_title": "",
                    "server_banner": "",
                    "ssh_banner": "",
                    "ttl": None,
                    "os_hint": "",
                    "roles": [],
                    "sources": [source] if source else [],
                    "open_ports": [],
                    "port_labels": [],
                    "ping_ms": None,
                    "verified_at": "",
                    "first_seen": now,
                    "last_seen": now,
                    "note": self._notes.get(target_key, ""),
                }
                self._devices[target_key] = rec
            else:
                rec["last_seen"] = now
                if norm_mac and not rec.get("mac_type"):
                    rec["mac_type"] = classify_mac_type(norm_mac)
                if ip and not rec["ip"]:
                    rec["ip"] = ip
                elif ip and source in ("PROFINET DCP", "EtherNet/IP", "ARP Reply", "ARP Broadcast"):
                    # Only trusted LAN identity sources may replace an IP on an existing MAC record
                    try:
                        ip_obj = ipaddress.IPv4Address(ip)
                        if ip_obj.is_private or ip_obj.is_link_local or not rec["ip"]:
                            rec["ip"] = ip
                    except ValueError:
                        pass
                if source and source not in rec["sources"]:
                    rec["sources"].append(source)

            if extra:
                for field in (
                    "netmask", "gateway", "station_name", "product_name", "device_type", "serial", "revision", "ams_net_id",
                    "hostname", "netbios_name", "workgroup", "mdns_name", "manufacturer", "model_name",
                    "friendly_name", "http_title", "server_banner", "ssh_banner", "os_hint",
                ):
                    val = extra.get(field)
                    if val:
                        rec[field] = val
                if extra.get("ttl") and not rec.get("ttl"):
                    ttl_val = int(extra["ttl"])
                    if 0 < ttl_val <= 255:
                        rec["ttl"] = ttl_val
                        if not rec.get("os_hint"):
                            rec["os_hint"] = classify_ttl(ttl_val)
                if not rec.get("station_name") and extra.get("product_name"):
                    rec["station_name"] = extra["product_name"]
                if extra.get("ping_ms") is not None and rec.get("ping_ms") is None:
                    rec["ping_ms"] = extra["ping_ms"]
                if extra.get("roles"):
                    for r in extra["roles"]:
                        if r and r not in rec.setdefault("roles", []):
                            rec["roles"].append(r)
                if extra.get("discovered_ports"):
                    merged_ports = sorted(set(rec["open_ports"]) | set(extra["discovered_ports"]))
                    rec["open_ports"] = merged_ports
                    rec["port_labels"] = [{"port": p, "label": port_label(p)[0], "category": port_label(p)[1]} for p in merged_ports]
                if extra.get("vendor"):
                    rec["vendor"] = extra["vendor"]
                    rec["is_industrial_oui"] = True
                elif extra.get("manufacturer") and not rec.get("is_industrial_oui"):
                    rec["vendor"] = extra["manufacturer"]
                    rec["is_industrial_oui"] = True
                if extra.get("category") and extra["category"] != "Device":
                    rec["category"] = extra["category"]

            rec["category"] = infer_category(
                rec["category"] if rec["category"] != "Device" else mac_cat,
                rec["open_ports"],
                rec.get("device_type"),
                extra.get("device_type") if extra else None,
            )

            rec["subnet"] = analyze_subnet_relation(rec["ip"], selected_adapter, all_adapters or [])
            return rec

    def start_scan(self, adapter_id: str, mode: str = "quick", custom_range: str = "") -> dict[str, Any]:
        with self._lock:
            if self._running:
                return {"ok": False, "error": "A scan is already running. Stop it first."}
            if self._verifying_all:
                return {"ok": False, "error": "Port verification is running. Stop or wait for it first."}

        chosen, all_adapters = self._find_adapter(adapter_id)
        if not chosen:
            return {"ok": False, "error": "No network adapter found."}

        if mode == "custom":
            try:
                custom_ips = parse_custom_targets(custom_range)
                if not custom_ips:
                    return {"ok": False, "error": "Enter a valid CIDR or IP range (e.g. 10.0.0.0/24)."}
            except ValueError as exc:
                return {"ok": False, "error": str(exc)}
        else:
            custom_ips = []

        self._stop_event.clear()
        with self._lock:
            self._running = True
            self._mode = mode
            self._phase = "Starting..."
            self._progress = 1.0
            self._current_target = ""
            self._packets_sent = 0
            self._packets_recv = 0
            self._error = ""
            self._notice = ""
            self._last_seen_frame.clear()
            self._selected_adapter_id = chosen["id"]
            self._started_at = time.monotonic()
            self._finished_at = None

        self._thread = threading.Thread(
            target=self._run_scan_worker,
            args=(chosen, all_adapters, mode, custom_ips),
            daemon=True,
        )
        self._thread.start()
        return {"ok": True, "adapter": chosen["name"], "mode": mode}

    def stop_scan(self) -> dict[str, Any]:
        self._stop_event.set()
        self._verify_stop.set()
        with self._lock:
            if self._running:
                self._phase = "Stopping..."
            elif self._verifying_all:
                self._phase = "Stopping verification..."
        return {"ok": True}

    def clear_devices(self) -> None:
        with self._lock:
            self._devices.clear()

    def set_note(self, key: str, note: str) -> None:
        clean = note.strip()[:300]
        with self._lock:
            if clean:
                self._notes[key] = clean
            else:
                self._notes.pop(key, None)
            if key in self._devices:
                self._devices[key]["note"] = clean
            snapshot = dict(self._notes)
        if self._notes_enabled:
            _save_notes(snapshot)

    def get_state(self) -> dict[str, Any]:
        with self._lock:
            elapsed = 0.0
            if self._started_at is not None:
                end = self._finished_at if self._finished_at is not None else time.monotonic()
                elapsed = round(max(0.0, end - self._started_at), 1)

            devs = [
                {
                    **d,
                    "sources": list(d["sources"]),
                    "roles": list(d.get("roles", [])),
                    "open_ports": list(d["open_ports"]),
                    "port_labels": list(d["port_labels"]),
                    "subnet": dict(d.get("subnet") or {}),
                }
                for d in self._devices.values()
            ]

            def dev_sort(item: dict[str, Any]) -> tuple[int, str]:
                ip = item.get("ip") or ""
                if not ip:
                    return (0xFFFFFFFF, item.get("mac", ""))
                try:
                    return (int(ipaddress.IPv4Address(ip)), item.get("mac", ""))
                except ValueError:
                    return (0xFFFFFFFE, item.get("mac", ""))

            devs.sort(key=dev_sort)
            return {
                "running": self._running,
                "mode": self._mode,
                "phase": self._phase,
                "progress": round(self._progress, 1),
                "current_target": self._current_target,
                "packets_sent": self._packets_sent,
                "packets_recv": self._packets_recv,
                "elapsed_sec": elapsed,
                "error": self._error,
                "notice": self._notice,
                "adapter_id": self._selected_adapter_id,
                "verifying_key": self._verifying_key,
                "verifying_all": self._verifying_all,
                "verifying_done": self._verifying_done,
                "verifying_total": self._verifying_total,
                "devices": devs,
            }

    def _run_scan_worker(
        self,
        adapter: dict[str, Any],
        all_adapters: list[dict[str, Any]],
        mode: str,
        custom_ips: list[str],
    ) -> None:
        try:
            np_st = npcap_status(list_npcap_devices())
            if adapter.get("has_npcap") and adapter.get("mac") and np_st.get("ready"):
                self._run_npcap_scan(adapter, all_adapters, mode, custom_ips)
            else:
                self._run_fallback_scan(adapter, all_adapters, mode, custom_ips)
            # Zero-delay Gateway / DNS role tags only (no blocking post-scan probes!)
            if mode != "watch" and not self._stop_event.is_set():
                self._tag_gateway_dns_fast(adapter, all_adapters)
        except Exception as exc:
            with self._lock:
                self._error = str(exc)
                self._phase = "Error"
        finally:
            with self._lock:
                self._running = False
                self._finished_at = time.monotonic()
                if not self._error:
                    if self._stop_event.is_set():
                        self._phase = "Stopped"
                    else:
                        self._phase = "Complete"
                        self._progress = 100.0
                self._current_target = ""

    def _drain_pcap_now(
        self,
        sess: PcapSession,
        our_mac: bytes,
        adapter: dict[str, Any],
        all_adapters: list[dict[str, Any]],
    ) -> None:
        """Instant non-blocking drain (zero sleep) — safe with kernel BPF filtering."""
        adapter_ip = adapter.get("ip") or ""
        for _ in range(512):
            if self._stop_event.is_set():
                break
            frame = sess.recv()
            if frame is None:
                break
            if len(frame) >= 12 and frame[6:12] == our_mac:
                continue
            self._handle_captured_frame(frame, our_mac, adapter_ip, adapter, all_adapters)

    def _handle_captured_frame(
        self,
        frame: bytes,
        our_mac: bytes,
        adapter_ip: str,
        adapter: dict[str, Any],
        all_adapters: list[dict[str, Any]],
    ) -> None:
        with self._lock:
            self._packets_recv += 1
        parsed = parse_frame(frame, our_mac)
        if not parsed:
            return
        mac = parsed.get("mac", "")
        ip = parsed.get("ip", "")
        kind = parsed.get("kind", "")
        src_lbl = parsed.get("source", "")

        # Fast duplicate-frame skip so repeated frames never slow down discovery
        if kind in ("arp", "udp", "ipv4") and mac and ip:
            fk = (mac, ip, src_lbl)
            now_m = time.monotonic()
            prev_m = self._last_seen_frame.get(fk, 0.0)
            if now_m - prev_m < 2.0:
                return
            self._last_seen_frame[fk] = now_m

        if kind in ("dcp", "enip", "lldp", "ads", "slmp", "dhcp"):
            self._upsert_device(mac, ip, src_lbl, parsed, adapter, all_adapters)
        elif kind == "arp":
            if ip and ip != adapter_ip:
                self._upsert_device(mac, ip, src_lbl, None, adapter, all_adapters)
        elif kind == "arp_probe":
            self._upsert_device(mac, "", "ARP Probe (No IP yet)", None, adapter, all_adapters)
        elif kind == "profinet_raw":
            self._upsert_device(mac, "", "PROFINET Frame", None, adapter, all_adapters)
        elif kind in ("udp", "ipv4") and ip and ip != adapter_ip:
            # CRITICAL: Ignore public internet traffic forwarded through a router/hotspot MAC!
            try:
                ip_obj = ipaddress.IPv4Address(ip)
                if (ip_obj.is_private or ip_obj.is_link_local) and not ip_obj.is_multicast:
                    self._upsert_device(mac, ip, src_lbl, {"ttl": parsed.get("ttl")}, adapter, all_adapters)
            except ValueError:
                pass

    def _drain_pcap(
        self,
        sess: PcapSession,
        our_mac: bytes,
        duration: float,
        adapter: dict[str, Any],
        all_adapters: list[dict[str, Any]],
    ) -> None:
        end = time.monotonic() + duration
        adapter_ip = adapter.get("ip") or ""
        empty_streak = 0
        while time.monotonic() < end and not self._stop_event.is_set():
            frame = sess.recv()
            if frame is None:
                empty_streak += 1
                if empty_streak >= 8:
                    time.sleep(0.001)
                    empty_streak = 0
                continue
            empty_streak = 0
            if len(frame) >= 12 and frame[6:12] == our_mac:
                continue
            self._handle_captured_frame(frame, our_mac, adapter_ip, adapter, all_adapters)

    def _send_frame(self, sess: PcapSession, frame: bytes) -> None:
        if sess.send(frame):
            with self._lock:
                self._packets_sent += 1

    def _send_discovery_broadcasts(self, sess: PcapSession, our_mac: bytes, adapter_ip: str) -> None:
        self._send_frame(sess, build_profinet_dcp_identify_all(our_mac))

        enip_pl = build_enip_list_identity_payload()
        slmp_pls = build_slmp_node_search_payloads()
        ads_pl = build_beckhoff_ads_discovery_payload(adapter_ip or "192.168.1.249")

        src_ips = ["0.0.0.0"]
        if adapter_ip:
            src_ips.append(adapter_ip)
        for sip in src_ips:
            self._send_frame(sess, build_udp_frame(our_mac, BROADCAST_MAC, sip, "255.255.255.255", 44818, 44818, enip_pl))
            self._send_frame(sess, build_udp_frame(our_mac, BROADCAST_MAC, sip, "255.255.255.255", 48899, 48899, ads_pl))
            for dp in (45237, 5006, 5560):
                for spl in slmp_pls:
                    self._send_frame(sess, build_udp_frame(our_mac, BROADCAST_MAC, sip, "255.255.255.255", 45238 if dp == 45237 else 50100, dp, spl))

        if adapter_ip and "." in adapter_ip:
            parts = adapter_ip.split(".")
            sub_bcast = f"{parts[0]}.{parts[1]}.{parts[2]}.255"
            self._send_frame(sess, build_udp_frame(our_mac, BROADCAST_MAC, adapter_ip, sub_bcast, 44818, 44818, enip_pl))
            self._send_frame(sess, build_udp_frame(our_mac, BROADCAST_MAC, adapter_ip, sub_bcast, 48899, 48899, ads_pl))

    def _run_npcap_scan(
        self,
        adapter: dict[str, Any],
        all_adapters: list[dict[str, Any]],
        mode: str,
        custom_ips: list[str],
    ) -> None:
        our_mac = mac_to_bytes(adapter["mac"])
        adapter_ip = adapter.get("ip") or ""
        adapter_cidr = adapter.get("cidr") or ""

        with PcapSession(adapter["npcap_name"], bpf_filter=DISCOVERY_BPF_FILTER) as sess:
            if mode == "watch":
                with self._lock:
                    self._phase = "Watching for devices (power on or plug in cable)..."
                    self._progress = 100.0
                last_bcast = 0.0
                while not self._stop_event.is_set():
                    if time.monotonic() - last_bcast >= 8.0:
                        self._send_discovery_broadcasts(sess, our_mac, adapter_ip)
                        last_bcast = time.monotonic()
                    self._drain_pcap(sess, our_mac, 0.25, adapter, all_adapters)
                return

            with self._lock:
                self._phase = "Sending PROFINET, EtherNet/IP, SLMP & ADS discovery..."
                self._progress = 5.0
            self._send_discovery_broadcasts(sess, our_mac, adapter_ip)
            self._drain_pcap(sess, our_mac, 0.9, adapter, all_adapters)
            if self._stop_event.is_set():
                return

            targets: list[list[str]] = []
            if mode == "custom":
                for i in range(0, len(custom_ips), 254):
                    targets.append(custom_ips[i:i + 254])
            elif mode == "full192":
                ordered = list(COMMON_192_168_SUBNETS) + [x for x in range(256) if x not in COMMON_192_168_SUBNETS]
                for x in ordered:
                    targets.append([f"192.168.{x}.{d}" for d in range(1, 255)])
            else:
                seen_subs: set[tuple[int, int, int]] = set()
                if adapter_ip:
                    p = adapter_ip.split(".")
                    if len(p) == 4:
                        sub = (int(p[0]), int(p[1]), int(p[2]))
                        seen_subs.add(sub)
                        targets.append([
                            f"{sub[0]}.{sub[1]}.{sub[2]}.{d}"
                            for d in range(1, 255)
                            if f"{sub[0]}.{sub[1]}.{sub[2]}.{d}" != adapter_ip
                        ])
                for x in COMMON_192_168_SUBNETS:
                    sub = (192, 168, x)
                    if sub not in seen_subs:
                        seen_subs.add(sub)
                        targets.append([f"192.168.{x}.{d}" for d in range(1, 255)])
                for sub in COMMON_OTHER_SUBNETS:
                    if sub not in seen_subs:
                        seen_subs.add(sub)
                        targets.append([f"{sub[0]}.{sub[1]}.{sub[2]}.{d}" for d in range(1, 255)])

            total_batches = max(1, len(targets))
            for idx, batch in enumerate(targets):
                if self._stop_event.is_set():
                    return
                label = batch[0].rsplit(".", 1)[0] + ".0/24" if len(batch) > 1 else batch[0]
                with self._lock:
                    self._phase = f"Sweeping Layer 2 ARP ({idx + 1}/{total_batches} subnets)"
                    self._current_target = label
                    self._progress = 10.0 + (82.0 * (idx / total_batches))
                    known_ips = self._known_ips_locked()

                for ip in batch:
                    if ip == adapter_ip:
                        continue
                    sip = _pick_sender_ip_for_target(ip, adapter_ip, adapter_cidr, known_ips)
                    self._send_frame(sess, build_arp_request(our_mac, sip, ip))

                # Instant non-blocking drain between subnets (kernel BPF keeps ring buffer tiny!)
                self._drain_pcap_now(sess, our_mac, adapter, all_adapters)

            with self._lock:
                self._phase = "Collecting late replies..."
                self._progress = 95.0
                self._current_target = ""
            self._drain_pcap(sess, our_mac, 0.55, adapter, all_adapters)

        # Also merge native OS ARP sweep/cache on the adapter's current subnet so even
        # Wi-Fi APs or hosts that ignore raw injected frames are always found immediately.
        if not self._stop_event.is_set() and adapter_ip:
            if IS_WINDOWS:
                try:
                    import subprocess as _sp
                    out = _sp.run(
                        ["arp", "-a"],
                        capture_output=True,
                        text=True,
                        timeout=1.5,
                        creationflags=getattr(_sp, "CREATE_NO_WINDOW", 0),
                    ).stdout
                    net = None
                    if adapter_cidr:
                        try:
                            net = ipaddress.IPv4Network(adapter_cidr, strict=False)
                        except ValueError:
                            net = None
                    for line in out.splitlines():
                        m = re.search(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})\s+dynamic", line)
                        if not m:
                            continue
                        ip_c, mac_c = m.group(1), m.group(2).replace("-", ":").upper()
                        if ip_c == adapter_ip:
                            continue
                        if net is not None:
                            try:
                                if ipaddress.IPv4Address(ip_c) not in net:
                                    continue
                            except ValueError:
                                continue
                        self._upsert_device(mac_c, ip_c, "ARP Cache", None, adapter, all_adapters)
                except Exception:
                    pass
            else:
                arp_map = read_posix_arp_table(adapter.get("name", ""))
                for ip_c, mac_c in arp_map.items():
                    if ip_c != adapter_ip:
                        self._upsert_device(mac_c, ip_c, "ARP Cache", None, adapter, all_adapters)

    def _run_udp_broadcast_round(
        self,
        adapter: dict[str, Any],
        all_adapters: list[dict[str, Any]],
        listen_sec: float = 0.85,
    ) -> None:
        """Send EtherNet/IP, Beckhoff ADS, and Mitsubishi SLMP UDP broadcasts & parse replies."""
        adapter_ip = adapter.get("ip") or ""
        if not adapter_ip:
            return

        enip_pl = build_enip_list_identity_payload()
        ads_pl = build_beckhoff_ads_discovery_payload(adapter_ip)
        slmp_pls = build_slmp_node_search_payloads()

        targets: list[tuple[int, bytes, str]] = [
            (44818, enip_pl, "enip"),
            (48899, ads_pl, "ads"),
        ]
        for dp in (45237, 5006, 5560):
            for spl in slmp_pls:
                targets.append((dp, spl, "slmp"))

        bcast_addrs = ["255.255.255.255"]
        if adapter.get("cidr"):
            try:
                net = ipaddress.IPv4Network(adapter["cidr"], strict=False)
                bcast_addrs.append(str(net.broadcast_address))
            except ValueError:
                pass

        sockets: list[tuple[socket.socket, str, int]] = []
        try:
            for dport, payload, kind in targets:
                if self._stop_event.is_set():
                    break
                try:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
                    sock.settimeout(0.05)
                    sock.bind((adapter_ip, 0))
                    for baddr in set(bcast_addrs):
                        try:
                            sock.sendto(payload, (baddr, dport))
                            with self._lock:
                                self._packets_sent += 1
                        except OSError:
                            pass
                    sockets.append((sock, kind, dport))
                except OSError:
                    continue

            t_end = time.monotonic() + listen_sec
            while time.monotonic() < t_end and not self._stop_event.is_set() and sockets:
                for sock, kind, dport in sockets:
                    try:
                        data, (rip, _rp) = sock.recvfrom(4096)
                    except (socket.timeout, OSError):
                        continue
                    if rip == adapter_ip:
                        continue
                    with self._lock:
                        self._packets_recv += 1
                    parsed = None
                    if kind == "enip":
                        parsed = parse_enip_list_identity(data)
                        src_name = "EtherNet/IP"
                    elif kind == "ads":
                        parsed = parse_beckhoff_ads(data)
                        src_name = "Beckhoff ADS"
                    else:
                        parsed = parse_slmp_response(data)
                        src_name = "Mitsubishi SLMP"

                    if parsed:
                        self._upsert_device("", parsed.get("ip") or rip, src_name, parsed, adapter, all_adapters)
                    else:
                        self._upsert_device("", rip, f"UDP/{dport}", None, adapter, all_adapters)
        finally:
            for sock, _kind, _dport in sockets:
                try:
                    sock.close()
                except OSError:
                    pass

    def _run_fallback_scan(
        self,
        adapter: dict[str, Any],
        all_adapters: list[dict[str, Any]],
        mode: str,
        custom_ips: list[str],
    ) -> None:
        """Driver-free standard Windows discovery: UDP protocol broadcasts + native SendARP."""
        adapter_ip = adapter.get("ip") or ""
        if not adapter_ip:
            st = npcap_status(list_npcap_devices())
            if st.get("restricted"):
                raise RuntimeError(
                    "This adapter has no IPv4 address and Npcap is restricted to Administrators. "
                    "Restart Max Ip Finder as Administrator to scan unconfigured adapters."
                )
            raise RuntimeError(
                "This adapter has no IPv4 address. Assign a temporary IP on the adapter, "
                "or install Npcap to discover devices across subnets or with no IP."
            )

        if mode == "full192":
            with self._lock:
                self._notice = (
                    "Full 192.168.x.x sweep requires Layer 2 access (Npcap on Windows, Admin/ChmodBPF on macOS). "
                    "Scanning your adapter's current subnet instead."
                )
        elif mode == "quick":
            with self._lock:
                self._notice = (
                    "Standard mode: scanning your adapter's subnet via UDP broadcasts & ARP. "
                    + (
                        "Install Npcap (or restart as Admin if restricted) for cross-subnet scanning."
                        if IS_WINDOWS
                        else "Restart as Administrator (or install ChmodBPF) for cross-subnet scanning via libpcap."
                    )
                )

        if mode == "watch":
            with self._lock:
                self._phase = "Standard Watch: listening via UDP broadcasts & local ARP..."
                self._progress = 100.0
                self._notice = "Watch mode works best with Npcap for passive Layer 2 traffic."
            while not self._stop_event.is_set():
                self._run_udp_broadcast_round(adapter, all_adapters, listen_sec=1.0)
                if self._stop_event.is_set():
                    break
                # Wait in short steps so Stop responds immediately
                for _ in range(20):
                    if self._stop_event.is_set():
                        break
                    time.sleep(0.25)
            return

        with self._lock:
            self._phase = "Sending EtherNet/IP, SLMP & ADS broadcasts..."
            self._progress = 12.0
        self._run_udp_broadcast_round(adapter, all_adapters, listen_sec=0.9)
        if self._stop_event.is_set():
            return

        if mode == "custom" and custom_ips:
            ips = custom_ips[:1024]
            if len(custom_ips) > 1024:
                with self._lock:
                    self._notice = "Standard mode capped custom scan at 1,024 hosts. Install Npcap for larger sweeps."
        else:
            cidr = adapter.get("cidr") or ""
            try:
                net = ipaddress.IPv4Network(cidr, strict=False) if cidr else ipaddress.IPv4Network(f"{adapter_ip}/24", strict=False)
                if net.prefixlen < 22:
                    # Cap large subnets (/16 APIPA or 10.0.0.0/8) to the local /24 around adapter_ip
                    net = ipaddress.IPv4Network(f"{adapter_ip}/24", strict=False)
                ips = [str(h) for h in net.hosts() if str(h) != adapter_ip]
            except ValueError:
                parts = adapter_ip.split(".")
                ips = [f"{parts[0]}.{parts[1]}.{parts[2]}.{d}" for d in range(1, 255) if f"{parts[0]}.{parts[1]}.{parts[2]}.{d}" != adapter_ip]

        total = max(1, len(ips))
        with self._lock:
            self._phase = f"Scanning local subnet via ARP (0/{total})..."
            self._current_target = ips[0].rsplit(".", 1)[0] + ".0/24" if ips else ""
            self._progress = 20.0

        def probe(ip: str) -> tuple[str, str | None, float | None]:
            if self._stop_event.is_set():
                return (ip, None, None)
            with self._lock:
                self._packets_sent += 1
            if IS_WINDOWS:
                mac, rtt = send_arp_probe(ip, adapter_ip)
                return (ip, mac, rtt)
            rtt = ping_once_posix(ip, timeout_ms=280)
            return (ip, None, rtt)

        done = 0
        with ThreadPoolExecutor(max_workers=64) as ex:
            futures = [ex.submit(probe, ip) for ip in ips]
            for fut in as_completed(futures):
                if self._stop_event.is_set():
                    break
                ip, mac, rtt = fut.result()
                done += 1
                if mac or (not IS_WINDOWS and rtt is not None):
                    with self._lock:
                        self._packets_recv += 1
                    self._upsert_device(
                        mac or "",
                        ip,
                        "ARP Reply" if mac else "ICMP Ping",
                        {"ping_ms": rtt},
                        adapter,
                        all_adapters,
                    )
                if done % 8 == 0 or done == total:
                    with self._lock:
                        self._phase = f"Scanning local subnet ({done}/{total})"
                        self._progress = 20.0 + (76.0 * (done / total))

        # On macOS/Linux fallback, merge hardware MAC addresses from interface-scoped `arp -an`
        if not IS_WINDOWS and not self._stop_event.is_set():
            arp_map = read_posix_arp_table(adapter.get("name", ""))
            for ip, mac in arp_map.items():
                self._upsert_device(mac, ip, "ARP Cache", None, adapter, all_adapters)

    def _tag_gateway_dns_fast(
        self,
        adapter: dict[str, Any],
        all_adapters: list[dict[str, Any]],
    ) -> None:
        """Tag Gateway / DNS roles with zero network probes so scan finishes instantly."""
        with self._lock:
            has_ips = any(d.get("ip") for d in self._devices.values())
        if not has_ips:
            return
        try:
            net_ctx = get_network_context(adapter.get("name", ""), adapter.get("ip") or "")
        except Exception:
            return
        gw_set = set(net_ctx.get("gateways", []))
        dns_set = set(net_ctx.get("dns_servers", []))
        if not gw_set and not dns_set:
            return
        with self._lock:
            for d in self._devices.values():
                ip = d.get("ip") or ""
                if not ip:
                    continue
                roles = d.setdefault("roles", [])
                if ip in gw_set and "Gateway" not in roles:
                    roles.append("Gateway")
                if ip in dns_set and "DNS" not in roles:
                    roles.append("DNS")

    def _enrich_discovered(
        self,
        adapter: dict[str, Any],
        all_adapters: list[dict[str, Any]],
    ) -> None:
        """Fast post-scan enrichment: Gateway/DNS roles, SSDP/UPnP, mDNS, PTR, NetBIOS, Ping/TTL & HTTP/SSH banners."""
        with self._lock:
            targets = [
                {
                    "key": d["key"],
                    "mac": d.get("mac", ""),
                    "ip": d.get("ip", ""),
                    "need_ping": d.get("ping_ms") is None or not d.get("ttl"),
                    "open_ports": list(d.get("open_ports", [])),
                }
                for d in self._devices.values()
                if d.get("ip")
            ]
        if not targets or self._stop_event.is_set():
            return

        with self._lock:
            self._phase = f"Enriching device details (0/{min(len(targets), 64)})..."
            self._current_target = "DNS · NetBIOS · mDNS · UPnP · Banners"
            self._progress = max(self._progress, 94.0)

        adapter_ip = adapter.get("ip") or ""
        net_ctx = get_network_context(adapter.get("name", ""), adapter_ip)
        gw_set = set(net_ctx.get("gateways", []))
        dns_list = list(net_ctx.get("dns_servers", []))
        dns_set = set(dns_list)

        # Tag Gateway / DNS roles instantly before network probes
        for t in targets:
            roles: list[str] = []
            if t["ip"] in gw_set:
                roles.append("Gateway")
            if t["ip"] in dns_set:
                roles.append("DNS")
            if roles:
                self._upsert_device(t["mac"], t["ip"], "", {"roles": roles}, adapter, all_adapters)

        # Run SSDP/UPnP and mDNS discovery concurrently (~0.7s total)
        ssdp_map: dict[str, dict[str, str]] = {}
        mdns_map: dict[str, dict[str, str]] = {}
        if not self._stop_event.is_set():
            with ThreadPoolExecutor(max_workers=2) as mcast_ex:
                f_ssdp = mcast_ex.submit(discover_ssdp_upnp, adapter_ip, 0.7)
                f_mdns = mcast_ex.submit(discover_mdns_hosts, adapter_ip, 0.65)
                try:
                    ssdp_map = f_ssdp.result(timeout=2.2)
                except Exception:
                    ssdp_map = {}
                try:
                    mdns_map = f_mdns.result(timeout=1.6)
                except Exception:
                    mdns_map = {}

        for ip, info in ssdp_map.items():
            extra: dict[str, Any] = {}
            if info.get("friendly_name"):
                extra["friendly_name"] = info["friendly_name"]
                extra["station_name"] = info["friendly_name"]
            if info.get("manufacturer"):
                extra["manufacturer"] = info["manufacturer"]
            if info.get("model_name"):
                model = info["model_name"]
                if info.get("model_number") and info["model_number"] not in model:
                    model = f"{model} ({info['model_number']})"
                extra["model_name"] = model
            if info.get("serial"):
                extra["serial"] = info["serial"]
            if info.get("server_banner"):
                extra["server_banner"] = info["server_banner"]
            if extra:
                self._upsert_device("", ip, "UPnP / SSDP", extra, adapter, all_adapters)

        for ip, info in mdns_map.items():
            extra = {}
            if info.get("hostname"):
                extra["mdns_name"] = info["hostname"]
                extra["hostname"] = info["hostname"]
            if info.get("model"):
                extra["model_name"] = info["model"]
            if extra:
                self._upsert_device("", ip, "mDNS", extra, adapter, all_adapters)

        # Cap per-host active banner/NetBIOS probes to 64 devices to stay fast on large sweeps
        enrich_slice = targets[:64]
        done = 0
        total = max(1, len(enrich_slice))

        def _probe_one(item: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
            if self._stop_event.is_set():
                return (item, {})
            meta = enrich_device_quick(
                item["ip"],
                dns_servers=dns_list or list(gw_set),
                need_ping=item["need_ping"],
                known_ports=item["open_ports"] or None,
            )
            return (item, meta)

        with ThreadPoolExecutor(max_workers=min(32, total)) as ex:
            for item, meta in ex.map(_probe_one, enrich_slice):
                if self._stop_event.is_set():
                    break
                done += 1
                if meta:
                    src = "NetBIOS" if meta.get("netbios_name") else ""
                    self._upsert_device(item["mac"], item["ip"], src, meta, adapter, all_adapters)
                if done % 4 == 0 or done == total:
                    with self._lock:
                        self._phase = f"Enriching device details ({done}/{total})"
                        self._progress = round(94.0 + (5.0 * (done / total)), 1)

    def verify_device(self, key: str, adapter_id: str = "") -> dict[str, Any]:
        """Non-intrusive Layer 2 ICMP + TCP SYN+RST port check + unicast ENIP/SLMP/ADS probe."""
        with self._verify_lock:
            with self._lock:
                dev = self._devices.get(key)
                if not dev:
                    return {"ok": False, "error": "Device not found."}
                if not dev.get("ip"):
                    return {"ok": False, "error": "Device has no IPv4 address yet."}
                ip = dev["ip"]
                mac_str = dev.get("mac", "")
                self._verifying_key = key

            try:
                chosen, all_adapters = self._find_adapter(adapter_id or self._selected_adapter_id)
                if not chosen:
                    return {"ok": False, "error": "No adapter available."}

                open_ports: list[int] = []
                ping_ms: float | None = None
                observed_ttl: int | None = None
                extra_meta: dict[str, Any] = {}

                np_st = npcap_status(list_npcap_devices())
                if chosen.get("has_npcap") and chosen.get("mac") and mac_str and np_st.get("ready"):
                    our_mac = mac_to_bytes(chosen["mac"])
                    dst_mac = mac_to_bytes(mac_str)
                    with self._lock:
                        known_ips = self._known_ips_locked()
                    src_ip = _pick_sender_ip_for_target(ip, chosen.get("ip", ""), chosen.get("cidr", ""), known_ips)

                    with PcapSession(chosen["npcap_name"], bpf_filter=f"arp or icmp or host {ip}") as sess:
                        t0 = time.monotonic()
                        sess.send(build_icmp_echo(our_mac, dst_mac, src_ip, ip, seq=1))
                        t_end = t0 + 0.55
                        while time.monotonic() < t_end:
                            frame = sess.recv()
                            if not frame:
                                time.sleep(0.001)
                                continue
                            parsed = parse_frame(frame, our_mac)
                            if not parsed:
                                continue
                            if parsed.get("kind") == "arp" and parsed.get("op") == 1 and parsed.get("target_ip") == src_ip:
                                sess.send(build_arp_reply(our_mac, src_ip, mac_to_bytes(parsed["mac"]), parsed["ip"]))
                            elif parsed.get("kind") == "icmp" and parsed.get("ip") == ip and parsed.get("icmp_type") == 0:
                                ping_ms = round((time.monotonic() - t0) * 1000.0, 1)
                                if parsed.get("ttl"):
                                    observed_ttl = int(parsed["ttl"])
                                break

                        port_by_sport: dict[int, int] = {}
                        for idx, (dport, _label, _cat) in enumerate(INDUSTRIAL_TCP_PORTS):
                            sport = 54000 + idx
                            port_by_sport[sport] = dport
                            sess.send(build_tcp_segment(our_mac, dst_mac, src_ip, ip, sport, dport, flags=0x02))

                        sess.send(build_udp_frame(our_mac, dst_mac, src_ip, ip, 44818, 44818, build_enip_list_identity_payload()))
                        sess.send(build_udp_frame(our_mac, dst_mac, src_ip, ip, 48899, 48899, build_beckhoff_ads_discovery_payload(src_ip)))
                        for spl in build_slmp_node_search_payloads():
                            sess.send(build_udp_frame(our_mac, dst_mac, src_ip, ip, 45238, 45237, spl))

                        seen_ports: set[int] = set()
                        t_end = time.monotonic() + 1.15
                        while time.monotonic() < t_end:
                            frame = sess.recv()
                            if not frame:
                                time.sleep(0.001)
                                continue
                            parsed = parse_frame(frame, our_mac)
                            if not parsed:
                                continue
                            if parsed.get("kind") == "arp" and parsed.get("op") == 1 and parsed.get("target_ip") == src_ip:
                                sess.send(build_arp_reply(our_mac, src_ip, mac_to_bytes(parsed["mac"]), parsed["ip"]))
                            elif parsed.get("kind") == "tcp" and parsed.get("ip") == ip:
                                flags = parsed.get("flags", 0)
                                dp = parsed.get("src_port", 0)
                                sp = parsed.get("dst_port", 0)
                                if (flags & 0x12) == 0x12 and sp in port_by_sport:
                                    rst = build_tcp_segment(our_mac, dst_mac, src_ip, ip, sp, dp, seq=parsed["ack"], flags=0x04)
                                    sess.send(rst)
                                    if dp not in seen_ports:
                                        seen_ports.add(dp)
                                        open_ports.append(dp)
                                    if parsed.get("ttl") and not observed_ttl:
                                        observed_ttl = int(parsed["ttl"])
                            elif parsed.get("kind") in ("enip", "ads", "slmp") and parsed.get("mac") == mac_str:
                                for mk, mv in parsed.items():
                                    if mv:
                                        extra_meta[mk] = mv
                            elif parsed.get("kind") == "icmp" and parsed.get("ip") == ip and parsed.get("icmp_type") == 0 and ping_ms is None:
                                ping_ms = round((time.monotonic() - t0) * 1000.0, 1)
                                if parsed.get("ttl"):
                                    observed_ttl = int(parsed["ttl"])
                else:
                    # Driver-free fallback: SendARP (Windows) / ICMP+arp (macOS/Linux) + TCP connect with immediate RST
                    if IS_WINDOWS:
                        arp_mac, rtt = send_arp_probe(ip, chosen.get("ip", ""))
                    else:
                        rtt = ping_once_posix(ip, timeout_ms=450)
                        arp_mac = read_posix_arp_table(chosen.get("name", "")).get(ip)
                    if rtt is not None:
                        ping_ms = rtt
                    if arp_mac and not mac_str:
                        extra_meta["discovered_mac"] = arp_mac

                    def check_port(entry: tuple[int, str, str]) -> int | None:
                        port = entry[0]
                        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                        s.settimeout(0.32)
                        try:
                            s.connect((ip, port))
                            return port
                        except OSError:
                            return None
                        finally:
                            _close_socket_rst(s)

                    with ThreadPoolExecutor(max_workers=16) as ex:
                        for res in ex.map(check_port, INDUSTRIAL_TCP_PORTS):
                            if res is not None:
                                open_ports.append(res)

                open_ports.sort()
                # Grab HTTP/SSH banners + PTR/NetBIOS/TTL when verifying a device
                net_ctx = get_network_context(chosen.get("name", ""), chosen.get("ip", ""))
                enrich_meta = enrich_device_quick(
                    ip,
                    dns_servers=net_ctx.get("dns_servers") or net_ctx.get("gateways"),
                    need_ping=(ping_ms is None or observed_ttl is None),
                    known_ports=open_ports,
                )
                for ek, ev in enrich_meta.items():
                    if ek not in ("discovered_ports", "ping_ms", "ttl") and ev and not extra_meta.get(ek):
                        extra_meta[ek] = ev
                if ping_ms is None and enrich_meta.get("ping_ms") is not None:
                    ping_ms = enrich_meta["ping_ms"]
                if observed_ttl is None and enrich_meta.get("ttl"):
                    observed_ttl = int(enrich_meta["ttl"])
                if open_ports:
                    for hp in (80, 8080):
                        if hp in open_ports and not extra_meta.get("http_title"):
                            hm = probe_http_banner(ip, port=hp, timeout=0.4)
                            if hm.get("http_title"):
                                extra_meta["http_title"] = hm["http_title"]
                            if hm.get("server_banner") and not extra_meta.get("server_banner"):
                                extra_meta["server_banner"] = hm["server_banner"]
                            break
                    if 22 in open_ports and not extra_meta.get("ssh_banner"):
                        sb = probe_ssh_banner(ip, port=22, timeout=0.35)
                        if sb:
                            extra_meta["ssh_banner"] = sb

                labels = [{"port": p, "label": port_label(p)[0], "category": port_label(p)[1]} for p in open_ports]
                discovered_mac = str(extra_meta.get("discovered_mac") or "").upper().replace("-", ":")

                with self._lock:
                    rec = self._devices.get(key)
                    if rec:
                        rec["open_ports"] = open_ports
                        rec["port_labels"] = labels
                        if ping_ms is not None:
                            rec["ping_ms"] = ping_ms
                        if observed_ttl is not None and 0 < observed_ttl <= 255:
                            rec["ttl"] = observed_ttl
                            rec["os_hint"] = classify_ttl(observed_ttl)
                        rec["verified_at"] = _now_iso()
                        roles = list(rec.get("roles", []))
                        if ip in set(net_ctx.get("gateways", [])) and "Gateway" not in roles:
                            roles.append("Gateway")
                        if ip in set(net_ctx.get("dns_servers", [])) and "DNS" not in roles:
                            roles.append("DNS")
                        rec["roles"] = roles
                        for f in (
                            "station_name", "product_name", "device_type", "serial", "revision", "ams_net_id",
                            "hostname", "netbios_name", "workgroup", "mdns_name", "manufacturer", "model_name",
                            "friendly_name", "http_title", "server_banner", "ssh_banner", "os_hint",
                        ):
                            if extra_meta.get(f):
                                rec[f] = extra_meta[f]
                        if extra_meta.get("vendor"):
                            rec["vendor"] = extra_meta["vendor"]
                            rec["is_industrial_oui"] = True
                        if extra_meta.get("source") and extra_meta["source"] not in rec["sources"]:
                            rec["sources"].append(extra_meta["source"])
                        if discovered_mac and not rec.get("mac"):
                            mv, mc, ind = lookup_mac_vendor(discovered_mac)
                            rec["mac"] = discovered_mac
                            rec["mac_vendor"] = mv
                            rec["mac_type"] = classify_mac_type(discovered_mac)
                            if not rec.get("is_industrial_oui") and ind:
                                rec["vendor"] = mv
                                rec["is_industrial_oui"] = True
                            if rec["category"] == "Device" and mc != "Device":
                                rec["category"] = mc
                            if key.startswith("IP:") and discovered_mac not in self._devices:
                                del self._devices[key]
                                rec["key"] = discovered_mac
                                if not rec.get("note") and discovered_mac in self._notes:
                                    rec["note"] = self._notes[discovered_mac]
                                self._devices[discovered_mac] = rec
                        rec["category"] = infer_category(
                            rec["category"],
                            open_ports,
                            rec.get("device_type"),
                            extra_meta.get("device_type"),
                        )
                        rec["subnet"] = analyze_subnet_relation(rec["ip"], chosen, all_adapters)
                        snapshot = {
                            **rec,
                            "sources": list(rec["sources"]),
                            "roles": list(rec.get("roles", [])),
                            "open_ports": list(rec["open_ports"]),
                            "port_labels": list(rec["port_labels"]),
                            "subnet": dict(rec["subnet"]),
                        }
                    else:
                        snapshot = {}
                return {"ok": True, "device": snapshot}
            except Exception as exc:
                return {"ok": False, "error": str(exc)}
            finally:
                with self._lock:
                    if self._verifying_key == key:
                        self._verifying_key = ""

    def start_verify_all(self, adapter_id: str = "") -> dict[str, Any]:
        """Verify all discovered devices with an IP in a cancellable background thread."""
        with self._lock:
            if self._running:
                return {"ok": False, "error": "Wait for the current scan to finish first."}
            if self._verifying_all:
                return {"ok": False, "error": "Verification is already running."}
            keys = [k for k, d in self._devices.items() if d.get("ip")]
            if not keys:
                return {"ok": False, "error": "No devices with IP addresses to verify."}
            self._verifying_all = True
            self._verifying_done = 0
            self._verifying_total = len(keys)
            self._phase = f"Verifying ports & latency (0/{len(keys)})..."
            self._progress = 1.0
            self._error = ""
            self._started_at = time.monotonic()
            self._finished_at = None

        self._verify_stop.clear()

        def worker() -> None:
            try:
                for idx, k in enumerate(keys, start=1):
                    if self._verify_stop.is_set():
                        break
                    self.verify_device(k, adapter_id)
                    with self._lock:
                        self._verifying_done = idx
                        self._progress = round(100.0 * (idx / len(keys)), 1)
                        self._phase = f"Verifying ports & latency ({idx}/{len(keys)})"
            finally:
                with self._lock:
                    stopped = self._verify_stop.is_set()
                    self._verifying_all = False
                    self._finished_at = time.monotonic()
                    self._phase = "Verification stopped" if stopped else f"Verified {self._verifying_done}/{self._verifying_total} device(s)"
                    if not stopped:
                        self._progress = 100.0

        self._verify_thread = threading.Thread(target=worker, daemon=True)
        self._verify_thread.start()
        return {"ok": True, "total": len(keys)}
