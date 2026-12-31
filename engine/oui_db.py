"""Verified industrial automation MAC OUI database, port map & factory defaults."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Optional

from . import get_user_data_dir

# Format: "XX:XX:XX": (Vendor Name, Primary Category)
# Only vendor-specific IEEE MA-L prefixes are listed (shared blocks excluded to avoid false positives).
INDUSTRIAL_OUIS: dict[str, tuple[str, str]] = {
    # Mitsubishi Electric (MELSEC FX5U, iQ-F, iQ-R, Q, L, GOT, FR drives, MR servos)
    "94:A4:B5": ("Mitsubishi Electric", "PLC"),
    "00:26:92": ("Mitsubishi Electric", "PLC"),
    "38:E0:8E": ("Mitsubishi Electric", "PLC"),
    "58:52:8A": ("Mitsubishi Electric", "PLC"),
    "10:4B:46": ("Mitsubishi Electric", "PLC"),
    "28:E9:8E": ("Mitsubishi Electric", "PLC"),
    "30:BE:3B": ("Mitsubishi Electric", "PLC"),

    # Siemens AG (SIMATIC S7-300/400/1200/1500, SINAMICS, SCALANCE, HMI)
    "08:00:06": ("Siemens", "PLC"),
    "00:01:E3": ("Siemens", "PLC"),
    "00:0B:A3": ("Siemens", "PLC"),
    "00:0E:8C": ("Siemens", "PLC"),
    "00:1B:1B": ("Siemens", "PLC"),
    "00:1C:06": ("Siemens", "PLC"),
    "28:63:36": ("Siemens", "PLC"),
    "AC:64:17": ("Siemens", "PLC"),
    "E0:DC:A0": ("Siemens", "PLC"),

    # Rockwell Automation / Allen-Bradley
    "00:00:BC": ("Rockwell / Allen-Bradley", "PLC"),
    "00:1D:9C": ("Rockwell / Allen-Bradley", "PLC"),
    "08:61:95": ("Rockwell / Allen-Bradley", "PLC"),
    "18:4C:08": ("Rockwell / Allen-Bradley", "PLC"),
    "34:C0:F9": ("Rockwell / Allen-Bradley", "PLC"),
    "E4:90:69": ("Rockwell / Allen-Bradley", "PLC"),
    "F4:54:33": ("Rockwell / Allen-Bradley", "PLC"),

    # Schneider Electric (Modicon M241/M262/M340/M580, Altivar drives)
    "00:00:54": ("Schneider Electric", "PLC"),
    "00:00:6C": ("Schneider Electric", "PLC"),
    "00:03:74": ("Schneider Electric", "PLC"),
    "00:04:17": ("Schneider Electric", "PLC"),
    "00:05:21": ("Schneider Electric", "PLC"),
    "00:11:00": ("Schneider Electric", "PLC"),
    "9C:0E:51": ("Schneider Electric", "PLC"),

    # ABB
    "00:00:23": ("ABB", "DCS"),

    # Omron
    "00:00:0A": ("Omron", "PLC"),
    "3C:F7:D1": ("Omron", "PLC"),
    "80:B5:C6": ("Omron", "PLC"),

    # Beckhoff Automation
    "00:01:05": ("Beckhoff", "PLC"),

    # Yokogawa
    "00:00:64": ("Yokogawa", "DCS"),

    # Honeywell
    "00:22:6A": ("Honeywell", "DCS"),
    "00:40:84": ("Honeywell", "DCS"),
    "00:30:AF": ("Honeywell", "DCS"),
    "00:00:81": ("Honeywell", "DCS"),

    # Emerson
    "00:09:F5": ("Emerson", "DCS"),
    "00:40:03": ("Emerson", "DCS"),
    "10:3A:5D": ("Emerson", "DCS"),

    # GE / Emerson PACSystems
    "00:09:91": ("GE / Emerson", "PLC"),

    # Delta Electronics
    "00:06:6E": ("Delta Electronics", "PLC"),
    "00:18:23": ("Delta Electronics", "PLC"),
    "20:F8:5E": ("Delta Electronics", "PLC"),

    # Yaskawa
    "00:20:B5": ("Yaskawa", "Drive"),

    # FANUC
    "00:E0:E4": ("FANUC", "Robot"),

    # Danfoss Drives
    "00:07:68": ("Danfoss Drives", "Drive"),
    "00:1B:08": ("Danfoss Drives", "Drive"),

    # SEW-Eurodrive
    "00:0F:69": ("SEW-Eurodrive", "Drive"),

    # Lenze
    "00:0A:86": ("Lenze", "Drive"),

    # KUKA Robotics
    "00:60:C8": ("KUKA Robotics", "Robot"),

    # Phoenix Contact
    "00:A0:45": ("Phoenix Contact", "PLC"),
    "A8:74:1D": ("Phoenix Contact", "PLC"),
    "CC:CC:EA": ("Phoenix Contact", "PLC"),

    # WAGO
    "00:30:DE": ("WAGO", "I/O"),

    # Festo
    "00:0E:F0": ("Festo", "I/O"),

    # ifm electronic
    "00:02:01": ("ifm electronic", "I/O"),
    "74:73:1D": ("ifm electronic", "I/O"),

    # Cognex
    "00:D0:24": ("Cognex", "Vision"),

    # SICK
    "00:06:77": ("SICK", "Vision"),

    # Weintek
    "00:0C:26": ("Weintek", "HMI"),

    # Red Lion
    "00:60:DA": ("Red Lion", "HMI"),
    "00:A0:1D": ("Red Lion", "HMI"),
    "00:07:AF": ("Red Lion", "HMI"),
    "00:13:47": ("Red Lion", "HMI"),
    "00:05:E4": ("Red Lion", "HMI"),

    # Moxa
    "00:90:E8": ("Moxa", "Network"),

    # Hirschmann / Belden
    "00:80:63": ("Hirschmann / Belden", "Network"),
    "64:60:38": ("Hirschmann / Belden", "Network"),
    "EC:74:BA": ("Hirschmann / Belden", "Network"),

    # Advantech
    "00:D0:C9": ("Advantech", "I/O"),
    "74:FE:48": ("Advantech", "I/O"),

    # Routers, Switches, Wi-Fi, Cameras, SBCs & IT Hardware (verified IEEE MA-L prefixes)
    "04:68:74": ("Cloud Network Technology", "Network"),
    "00:9E:C8": ("Xiaomi", "Network"),
    "00:C3:0A": ("Xiaomi", "Network"),
    "00:EC:0A": ("Xiaomi", "Network"),
    "04:10:6B": ("Xiaomi", "Network"),
    "28:6C:07": ("Xiaomi", "Network"),
    "CC:EB:5E": ("Xiaomi", "Network"),
    "00:31:92": ("TP-Link", "Network"),
    "00:1D:0F": ("TP-Link", "Network"),
    "64:70:02": ("TP-Link", "Network"),
    "00:0C:42": ("MikroTik", "Network"),
    "08:55:31": ("MikroTik", "Network"),
    "18:FD:74": ("MikroTik", "Network"),
    "24:D9:76": ("MikroTik", "Network"),
    "64:D1:54": ("MikroTik", "Network"),
    "E4:8D:8C": ("MikroTik", "Network"),
    "00:15:6D": ("Ubiquiti", "Network"),
    "00:27:22": ("Ubiquiti", "Network"),
    "04:18:D6": ("Ubiquiti", "Network"),
    "60:22:32": ("Ubiquiti", "Network"),
    "68:72:51": ("Ubiquiti", "Network"),
    "94:2A:6F": ("Ubiquiti", "Network"),
    "00:00:0C": ("Cisco", "Network"),
    "40:06:D5": ("Cisco", "Network"),
    "00:04:0F": ("ASUS", "Network"),
    "00:0C:6E": ("ASUS", "Network"),
    "00:17:31": ("ASUS", "Network"),
    "00:09:5B": ("Netgear", "Network"),
    "00:14:6C": ("Netgear", "Network"),
    "00:1E:2A": ("Netgear", "Network"),
    "E0:46:EE": ("Netgear", "Network"),
    "00:05:5D": ("D-Link", "Network"),
    "00:0D:88": ("D-Link", "Network"),
    "00:13:46": ("D-Link", "Network"),
    "BC:22:28": ("D-Link", "Network"),
    "D8:3A:DD": ("Raspberry Pi", "Device"),
    "B8:27:EB": ("Raspberry Pi", "Device"),
    "D4:8A:FC": ("Espressif", "I/O"),
    "E4:65:B8": ("Espressif", "I/O"),
    "18:80:25": ("Hikvision", "Vision"),
    "54:8C:81": ("Hikvision", "Vision"),
    "24:48:45": ("Hikvision", "Vision"),
    "BC:AD:28": ("Hikvision", "Vision"),
    "0C:75:D2": ("Hikvision", "Vision"),
    "74:C9:29": ("Dahua", "Vision"),
    "B8:A4:4F": ("Axis Communications", "Vision"),
    "00:1E:C2": ("Apple", "Device"),
    "A4:FC:14": ("Apple", "Device"),
    "A8:1A:F1": ("Apple", "Device"),
    "CC:08:FA": ("Apple", "Device"),
    "90:9B:6F": ("Apple", "Device"),
    "74:73:B4": ("Apple", "Device"),
    "B4:40:A4": ("Apple", "Device"),
    "48:B8:A3": ("Apple", "Device"),
    "F4:DB:E3": ("Apple", "Device"),
    "00:13:02": ("Intel", "Device"),
    "E4:C7:67": ("Intel", "Device"),
    "E0:D4:E8": ("Intel", "Device"),
    "3C:D9:2B": ("HP", "Device"),
    "9C:8E:99": ("HP", "Device"),
    "64:4E:D7": ("HP", "Device"),
}

SHARED_IEEE_BLOCKS: dict[str, str] = {
    "70:B3:D5": "IEEE MA-S Shared Block (check device name/ports)",
    "8C:1F:64": "IEEE MA-S Shared Block (check device name/ports)",
    "00:50:C2": "IEEE IAB Shared Block (check device name/ports)",
}

CIP_VENDOR_IDS: dict[int, tuple[str, str]] = {
    1: ("Rockwell / Allen-Bradley", "PLC"),
    2: ("Namco Controls", "I/O"),
    7: ("Honeywell", "DCS"),
    10: ("Parker Hannifin", "Drive"),
    11: ("Rockwell Automation / Reliance", "Drive"),
    12: ("ABB / Baldor", "Drive"),
    19: ("Schneider Electric / Modicon", "PLC"),
    21: ("Lenze", "Drive"),
    23: ("Festo", "I/O"),
    24: ("Mitsubishi Electric", "PLC"),
    26: ("ABB Robotics", "Robot"),
    28: ("FANUC Robotics", "Robot"),
    30: ("SICK", "Vision"),
    34: ("Siemens", "PLC"),
    39: ("Phoenix Contact", "PLC"),
    40: ("WAGO", "I/O"),
    43: ("Omron", "PLC"),
    44: ("Yaskawa", "Drive"),
    47: ("Beckhoff", "PLC"),
    48: ("Turck", "I/O"),
    50: ("Festo", "I/O"),
    58: ("ABB Drives", "Drive"),
    60: ("Banner Engineering", "Vision"),
    75: ("Danfoss Drives", "Drive"),
    90: ("SEW-Eurodrive", "Drive"),
    100: ("Cognex", "Vision"),
    108: ("Red Lion", "HMI"),
    144: ("Keyence", "Vision"),
    170: ("Delta Electronics", "PLC"),
    256: ("ifm electronic", "I/O"),
    283: ("B&R Automation", "PLC"),
    345: ("Moxa", "Network"),
    413: ("KUKA Robotics", "Robot"),
    480: ("Emerson", "DCS"),
    678: ("Yokogawa", "DCS"),
    808: ("Advantech", "I/O"),
}

CIP_DEVICE_TYPES: dict[int, str] = {
    0: "Generic Device",
    2: "AC Drive",
    3: "Motor Overload",
    4: "Limit Switch",
    6: "Discrete I/O",
    7: "General Purpose Discrete I/O",
    12: "Communications Adapter",
    14: "Programmable Logic Controller",
    16: "Position Controller",
    24: "HMI",
    27: "Pneumatic Valve",
    33: "Contactor",
    35: "Safety Discrete I/O",
    37: "DC Drive",
    38: "Soft Starter",
    40: "Encoder",
    43: "Generic CIP Device",
    44: "Managed Ethernet Switch",
}

PROFINET_VENDOR_IDS: dict[int, tuple[str, str]] = {
    0x002A: ("Siemens", "PLC"),
    0x00B0: ("Phoenix Contact", "PLC"),
    0x0100: ("WAGO", "I/O"),
    0x010A: ("Schneider Electric", "PLC"),
    0x010C: ("ABB", "Drive"),
    0x011D: ("Festo", "I/O"),
    0x011E: ("Beckhoff", "PLC"),
    0x012D: ("ifm electronic", "I/O"),
    0x0134: ("SEW-Eurodrive", "Drive"),
    0x0135: ("Lenze", "Drive"),
    0x013A: ("Rockwell / Allen-Bradley", "PLC"),
    0x014D: ("Danfoss Drives", "Drive"),
    0x0151: ("SICK", "Vision"),
    0x015C: ("Yaskawa", "Drive"),
    0x0161: ("KUKA Robotics", "Robot"),
    0x0173: ("Mitsubishi Electric", "PLC"),
    0x0176: ("FANUC", "Robot"),
    0x01A1: ("Omron", "PLC"),
    0x01B8: ("B&R Automation", "PLC"),
    0x01BF: ("Turck", "I/O"),
    0x01CB: ("Cognex", "Vision"),
    0x0217: ("Keyence", "Vision"),
    0x028C: ("Delta Electronics", "PLC"),
    0x02B3: ("Hirschmann / Belden", "Network"),
    0x0351: ("Moxa", "Network"),
}

INDUSTRIAL_TCP_PORTS: list[tuple[int, str, str]] = [
    (102, "S7comm/ISO-TSAP", "PLC"),
    (502, "Modbus/TCP", "PLC"),
    (5562, "MELSOFT (Mitsubishi)", "PLC"),
    (5007, "SLMP/MC-3E", "PLC"),
    (5002, "MC-Protocol", "PLC"),
    (5001, "MC-Protocol", "PLC"),
    (5000, "SLMP/MC", "PLC"),
    (44818, "EtherNet/IP", "PLC"),
    (4840, "OPC UA", "DCS"),
    (48898, "Beckhoff ADS", "PLC"),
    (9600, "Omron FINS", "PLC"),
    (8193, "FANUC FOCAS", "Robot"),
    (18245, "GE SRTP", "PLC"),
    (1962, "PCWorx (Phoenix)", "PLC"),
    (2455, "CODESYS v2", "PLC"),
    (1217, "CODESYS", "PLC"),
    (12289, "Yokogawa PC-Link", "DCS"),
    (20000, "DNP3", "DCS"),
    (2404, "IEC 60870-5-104", "DCS"),
    (47808, "BACnet", "DCS"),
    (34964, "PROFINET CM", "PLC"),
    (80, "HTTP Web", "Device"),
    (443, "HTTPS Web", "Device"),
    (8080, "HTTP-Alt", "Device"),
    (8443, "HTTPS-Alt", "Device"),
    (53, "DNS", "Network"),
    (554, "RTSP Camera", "Vision"),
    (1883, "MQTT IoT", "I/O"),
    (5357, "WSDAPI (Win)", "Device"),
    (9100, "JetDirect Printer", "Device"),
    (21, "FTP", "Device"),
    (23, "Telnet", "Device"),
    (22, "SSH", "Device"),
    (5900, "VNC (HMI)", "HMI"),
    (3389, "RDP", "Device"),
    (49152, "HMI/OPC", "HMI"),
]

_PORT_MAP: dict[int, tuple[str, str]] = {p: (n, c) for p, n, c in INDUSTRIAL_TCP_PORTS}

FACTORY_DEFAULTS: list[dict[str, str]] = [
    {"brand": "Mitsubishi Electric", "models": "FX5U / iQ-F / iQ-R / Q", "ip": "192.168.3.250", "mask": "255.255.255.0", "protocols": "MELSOFT TCP 5562, SLMP 5007/45237"},
    {"brand": "Siemens", "models": "S7-1200 / S7-1500 / SINAMICS", "ip": "192.168.0.1", "mask": "255.255.255.0", "protocols": "PROFINET DCP (0x8892), S7comm TCP 102"},
    {"brand": "Rockwell / Allen-Bradley", "models": "CompactLogix / ControlLogix / PowerFlex", "ip": "192.168.1.1 (or BOOTP/DHCP)", "mask": "255.255.255.0", "protocols": "EtherNet/IP UDP/TCP 44818"},
    {"brand": "Schneider Electric", "models": "Modicon M241/M262/M340/M580 / Altivar", "ip": "192.168.100.1 / 192.168.1.10", "mask": "255.255.255.0", "protocols": "Modbus/TCP 502, EtherNet/IP 44818"},
    {"brand": "ABB", "models": "AC500 / ACS580 / ACS880", "ip": "192.168.1.254 / 192.168.0.10", "mask": "255.255.255.0", "protocols": "Modbus/TCP 502, EtherNet/IP 44818, PROFINET"},
    {"brand": "Omron", "models": "NJ / NX / CJ2 / CP2E", "ip": "192.168.250.1", "mask": "255.255.255.0", "protocols": "FINS UDP/TCP 9600, EtherNet/IP 44818"},
    {"brand": "Beckhoff", "models": "CX / TwinCAT IPC", "ip": "DHCP / 169.254.x.x", "mask": "255.255.0.0", "protocols": "ADS UDP 48899 / TCP 48898"},
    {"brand": "Delta Electronics", "models": "AS / DVP-SE / C2000", "ip": "192.168.1.5", "mask": "255.255.255.0", "protocols": "Modbus/TCP 502, EtherNet/IP 44818"},
    {"brand": "Yaskawa", "models": "MP3300 / GA700 / Sigma-7", "ip": "192.168.1.1 / 192.168.1.20", "mask": "255.255.255.0", "protocols": "Modbus/TCP 502, EtherNet/IP 44818"},
    {"brand": "FANUC", "models": "30i/31i CNC / R-30iB Robot", "ip": "192.168.1.1", "mask": "255.255.255.0", "protocols": "FOCAS 8193, EtherNet/IP 44818"},
    {"brand": "Danfoss Drives", "models": "VLT / VACON FC Series", "ip": "192.168.1.10 / DHCP", "mask": "255.255.255.0", "protocols": "Modbus/TCP 502, PROFINET, EtherNet/IP"},
    {"brand": "SEW-Eurodrive", "models": "MOVIDRIVE / MOVITRAC", "ip": "192.168.10.4", "mask": "255.255.255.0", "protocols": "PROFINET DCP, EtherNet/IP, Modbus/TCP"},
    {"brand": "Yokogawa", "models": "CENTUM VP / FA-M3", "ip": "172.16.x.x / 192.168.1.1", "mask": "255.255.0.0", "protocols": "PC-Link 12289, Modbus/TCP 502, Vnet/IP"},
    {"brand": "Honeywell", "models": "ControlEdge / Experion C300", "ip": "192.168.1.1 / 10.x.x.x", "mask": "255.255.255.0", "protocols": "Modbus/TCP 502, OPC UA 4840, EtherNet/IP"},
    {"brand": "Emerson", "models": "DeltaV / Ovation / PACSystems", "ip": "10.4.x.x / 192.168.0.100", "mask": "255.255.255.0", "protocols": "SRTP 18245, OPC UA 4840, Modbus/TCP 502"},
    {"brand": "Phoenix Contact", "models": "PLCnext / ILC / FL Switch", "ip": "192.168.1.10 / 192.168.0.2", "mask": "255.255.255.0", "protocols": "PROFINET DCP, PCWorx 1962, OPC UA 4840"},
    {"brand": "WAGO", "models": "PFC100 / PFC200 / 750-8xx", "ip": "192.168.1.17", "mask": "255.255.255.0", "protocols": "CODESYS 2455, Modbus/TCP 502, HTTP 80"},
    {"brand": "Moxa", "models": "EDS Switch / NPort Gateway", "ip": "192.168.127.253 / .254", "mask": "255.255.255.0", "protocols": "HTTP 80, Telnet 23, SNMP 161"},
    {"brand": "Keyence / Cognex / SICK", "models": "Vision / Readers / Safety", "ip": "192.168.0.10 / 192.168.1.10", "mask": "255.255.255.0", "protocols": "EtherNet/IP 44818, PROFINET DCP"},
    {"brand": "Weintek / Red Lion", "models": "HMI / Protocol Converter", "ip": "192.168.1.100 / 192.168.0.20", "mask": "255.255.255.0", "protocols": "VNC 5900, HTTP 80, Modbus/TCP 502"},
]

COMMON_192_168_SUBNETS: list[int] = [
    3, 0, 1, 2, 100, 250, 10, 4, 5, 6, 7, 8, 9, 11, 12, 15, 16, 20, 30, 40,
    50, 60, 70, 80, 90, 99, 101, 110, 120, 121, 122, 127, 168, 200, 210, 254,
]

COMMON_OTHER_SUBNETS: list[tuple[int, int, int]] = [
    (10, 0, 0), (10, 0, 1), (10, 0, 2), (10, 1, 0), (10, 1, 1), (10, 4, 0),
    (10, 10, 0), (10, 10, 1), (10, 100, 0), (172, 16, 0), (172, 16, 1),
    (172, 16, 10), (172, 17, 0), (172, 20, 0), (172, 31, 0),
]


def get_custom_oui_path() -> Path:
    return get_user_data_dir() / "custom_oui.json"


def _load_custom_ouis() -> dict[str, tuple[str, str]]:
    out: dict[str, tuple[str, str]] = {}
    exe_dir = Path(sys.executable).resolve().parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parent.parent
    paths = [exe_dir / "custom_oui.json", get_custom_oui_path()]
    for path in paths:
        if not path.is_file():
            continue
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                continue
            for k, v in raw.items():
                prefix = str(k).upper().replace("-", ":")[:8]
                if len(prefix) != 8:
                    continue
                if isinstance(v, list) and len(v) >= 2:
                    out[prefix] = (str(v[0]), str(v[1]))
                elif isinstance(v, str):
                    out[prefix] = (v, "Device")
        except Exception:
            continue
    return out


_CUSTOM_OUIS: dict[str, tuple[str, str]] = _load_custom_ouis()


def reload_custom_ouis() -> int:
    global _CUSTOM_OUIS
    _CUSTOM_OUIS = _load_custom_ouis()
    return len(_CUSTOM_OUIS)


def classify_mac_type(mac: str) -> str:
    """Return human-readable IEEE MAC address scope label."""
    if not mac:
        return "Unknown"
    norm = mac.upper().replace("-", ":")
    parts = norm.split(":")
    if len(parts) < 1 or len(parts[0]) != 2:
        return "Unknown"
    try:
        first_byte = int(parts[0], 16)
    except ValueError:
        return "Unknown"
    if first_byte & 0x01:
        return "Multicast"
    if first_byte & 0x02:
        return "Private / Randomized (iOS / Android / Win)"
    return "Universal (Hardware)"


def lookup_mac_vendor(mac: str) -> tuple[str, str, bool]:
    """Return (vendor_name, category, is_known_oui)."""
    if not mac:
        return ("Unknown", "Device", False)
    norm = mac.upper().replace("-", ":")
    parts = norm.split(":")
    if len(parts) < 3 or any(len(p) != 2 for p in parts[:3]):
        return ("Unknown", "Device", False)
    prefix = ":".join(parts[:3])

    if prefix in _CUSTOM_OUIS:
        name, cat = _CUSTOM_OUIS[prefix]
        return (name, cat, True)
    if prefix in INDUSTRIAL_OUIS:
        name, cat = INDUSTRIAL_OUIS[prefix]
        return (name, cat, True)
    if prefix in SHARED_IEEE_BLOCKS:
        return (SHARED_IEEE_BLOCKS[prefix], "Device", False)

    try:
        first_byte = int(parts[0], 16)
        if first_byte & 0x02:
            return ("Randomized / Private MAC", "Device", False)
    except ValueError:
        pass
    return ("Unknown Vendor", "Device", False)


def port_label(port: int) -> tuple[str, str]:
    return _PORT_MAP.get(port, (f"TCP/{port}", "Device"))


def infer_category(
    mac_cat: str,
    open_ports: list[int],
    dcp_type: Optional[str] = None,
    cip_dev_type: Optional[str] = None,
) -> str:
    """Refine device category using protocol metadata and open ports."""
    combined_text = " ".join(x for x in (dcp_type, cip_dev_type) if x).lower()
    if any(k in combined_text for k in ("drive", "sinamics", "powerflex", "altivar", "inverter", "vfd", "servo", "movidrive")):
        return "Drive"
    if any(k in combined_text for k in ("robot", "kuka", "fanuc", "motoman", "cnc")):
        return "Robot"
    if any(k in combined_text for k in ("hmi", "panelview", "got", "comfort panel", "weintek")):
        return "HMI"
    if any(k in combined_text for k in ("switch", "scalance", "moxa", "hirschmann", "router")):
        return "Network"
    if any(k in combined_text for k in ("vision", "camera", "in-sight", "dataman", "scanner")):
        return "Vision"
    if any(k in combined_text for k in ("dcs", "centum", "deltav", "experion", "ovation")):
        return "DCS"
    if any(k in combined_text for k in ("i/o", "io-link", "coupler", "valve")):
        return "I/O"
    if any(k in combined_text for k in ("plc", "s7-", "controllogix", "compactlogix", "modicon", "fx5", "iq-f", "iq-r", "twincat", "sysmac", "micro8")):
        return "PLC"

    if mac_cat and mac_cat != "Device":
        return mac_cat

    port_set = set(open_ports)
    if 8193 in port_set:
        return "Robot"
    if port_set & {102, 5562, 5007, 5002, 5001, 5000, 44818, 48898, 9600, 18245, 1962, 2455, 1217, 34964}:
        return "PLC"
    if port_set & {12289, 20000, 2404, 47808}:
        return "DCS"
    if 502 in port_set:
        return "PLC"
    if 5900 in port_set:
        return "HMI"
    if 4840 in port_set:
        return "DCS"
    return mac_cat or "Device"
