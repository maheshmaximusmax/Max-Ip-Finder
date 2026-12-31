"""Multi-brand industrial Ethernet discovery packet builders and hardened parsers."""

from __future__ import annotations

import socket
import struct
from typing import Any

from .oui_db import CIP_DEVICE_TYPES, CIP_VENDOR_IDS, PROFINET_VENDOR_IDS

BROADCAST_MAC = b"\xff\xff\xff\xff\xff\xff"
PROFINET_DCP_MULTICAST = bytes.fromhex("010ecf000000")


def mac_to_bytes(mac_str: str) -> bytes:
    cleaned = mac_str.strip().replace("-", "").replace(":", "")
    if len(cleaned) != 12:
        raise ValueError(f"Invalid MAC address: {mac_str}")
    return bytes.fromhex(cleaned)


def bytes_to_mac(b: bytes) -> str:
    return ":".join(f"{x:02X}" for x in b[:6])


def inet_checksum(data: bytes) -> int:
    if len(data) & 1:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def build_ipv4_frame(
    src_mac: bytes,
    dst_mac: bytes,
    src_ip_str: str,
    dst_ip_str: str,
    proto: int,
    payload: bytes,
    ident: int = 0x1234,
) -> bytes:
    eth = dst_mac + src_mac + struct.pack("!H", 0x0800)
    src_ip = socket.inet_aton(src_ip_str)
    dst_ip = socket.inet_aton(dst_ip_str)
    ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), ident, 0, 64, proto, 0, src_ip, dst_ip)
    csum = inet_checksum(ip_hdr)
    ip_hdr = ip_hdr[:10] + struct.pack("!H", csum) + ip_hdr[12:]
    return eth + ip_hdr + payload


def build_udp_frame(
    src_mac: bytes,
    dst_mac: bytes,
    src_ip_str: str,
    dst_ip_str: str,
    src_port: int,
    dst_port: int,
    payload: bytes,
) -> bytes:
    udp = struct.pack("!HHHH", src_port, dst_port, 8 + len(payload), 0) + payload
    return build_ipv4_frame(src_mac, dst_mac, src_ip_str, dst_ip_str, 17, udp)


def build_tcp_segment(
    src_mac: bytes,
    dst_mac: bytes,
    src_ip_str: str,
    dst_ip_str: str,
    src_port: int,
    dst_port: int,
    seq: int = 1000,
    ack: int = 0,
    flags: int = 0x02,
) -> bytes:
    window = 65535 if (flags & 0x02) else 0
    tcp = struct.pack("!HHLLBBHHH", src_port, dst_port, seq, ack, 0x50, flags, window, 0, 0)
    pseudo = socket.inet_aton(src_ip_str) + socket.inet_aton(dst_ip_str) + struct.pack("!BBH", 0, 6, len(tcp))
    csum = inet_checksum(pseudo + tcp)
    tcp = tcp[:16] + struct.pack("!H", csum) + tcp[18:]
    return build_ipv4_frame(src_mac, dst_mac, src_ip_str, dst_ip_str, 6, tcp)


def build_icmp_echo(
    src_mac: bytes,
    dst_mac: bytes,
    src_ip_str: str,
    dst_ip_str: str,
    ident: int = 0x4D58,
    seq: int = 1,
) -> bytes:
    body = b"MAXIPFND"
    hdr = struct.pack("!BBHHH", 8, 0, 0, ident, seq) + body
    hdr = hdr[:2] + struct.pack("!H", inet_checksum(hdr)) + hdr[4:]
    return build_ipv4_frame(src_mac, dst_mac, src_ip_str, dst_ip_str, 1, hdr)


def build_arp_request(src_mac: bytes, src_ip_str: str, target_ip_str: str) -> bytes:
    eth = BROADCAST_MAC + src_mac + struct.pack("!H", 0x0806)
    arp = (
        struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1)
        + src_mac
        + socket.inet_aton(src_ip_str)
        + b"\x00" * 6
        + socket.inet_aton(target_ip_str)
    )
    return eth + arp


def build_arp_reply(src_mac: bytes, src_ip_str: str, dst_mac: bytes, dst_ip_str: str) -> bytes:
    eth = dst_mac + src_mac + struct.pack("!H", 0x0806)
    arp = (
        struct.pack("!HHBBH", 1, 0x0800, 6, 4, 2)
        + src_mac
        + socket.inet_aton(src_ip_str)
        + dst_mac
        + socket.inet_aton(dst_ip_str)
    )
    return eth + arp


# ---- Protocol Discovery Packet Builders ----

def build_profinet_dcp_identify_all(src_mac: bytes, xid: int = 0x04010002) -> bytes:
    """Layer 2 PROFINET DCP Identify All multicast frame (EtherType 0x8892)."""
    eth = PROFINET_DCP_MULTICAST + src_mac + struct.pack("!H", 0x8892)
    dcp = struct.pack("!HBB I HH BB H", 0xFEFE, 0x05, 0x00, xid, 0x0080, 0x0004, 0xFF, 0xFF, 0x0000)
    return eth + dcp


def build_enip_list_identity_payload() -> bytes:
    """EtherNet/IP CIP ListIdentity (0x0063) 24-byte encapsulation header."""
    return struct.pack("<HHII8sI", 0x0063, 0, 0, 0, b"MAXIPFND", 0)


def build_slmp_node_search_payloads() -> list[bytes]:
    """Mitsubishi SLMP 3E Binary Node Search (0x0E30) variations."""
    return [
        bytes.fromhex("500000ffff030006000a00300e0000"),
        bytes.fromhex("500000ffff03000c000a00300e0000000000000000"),
    ]


def build_beckhoff_ads_discovery_payload(src_ip_str: str) -> bytes:
    """Beckhoff TwinCAT UDP 48899 broadcast discovery request."""
    try:
        ip_bytes = socket.inet_aton(src_ip_str)
    except OSError:
        ip_bytes = b"\x00\x00\x00\x00"
    netid = ip_bytes + b"\x01\x01"
    return bytes.fromhex("03661471") + struct.pack("<III", 0, 1, 0) + netid + struct.pack("<HI", 0x2710, 0)


# ---- Protocol Parsers ----

def _clean_ascii(b: bytes) -> str:
    return "".join(ch for ch in b.decode("utf-8", errors="ignore") if ch >= " " and ch != "\x7f").strip()


def parse_profinet_dcp(payload: bytes) -> dict[str, Any] | None:
    """Parse a PROFINET DCP Identify Response frame payload (starting after EtherType 0x8892)."""
    if len(payload) < 12:
        return None
    frame_id, service_id, service_type, _xid, _delay, data_len = struct.unpack("!HBBIHH", payload[:12])
    if frame_id != 0xFEFF or service_id != 0x05 or service_type != 0x01:
        return None

    info: dict[str, Any] = {"protocol": "PROFINET DCP"}
    offset = 12
    end = min(len(payload), 12 + data_len)

    while offset + 4 <= end:
        opt, subopt, blen = struct.unpack("!BBH", payload[offset:offset + 4])
        offset += 4
        if offset + blen > end:
            break
        block = payload[offset:offset + blen]
        offset += blen + (blen & 1)
        if len(block) < 2:
            continue
        data = block[2:]

        if opt == 0x01 and subopt == 0x02 and len(data) >= 12:
            ip_s = socket.inet_ntoa(data[0:4])
            info["ip"] = ip_s if ip_s != "0.0.0.0" else ""
            info["netmask"] = socket.inet_ntoa(data[4:8])
            info["gateway"] = socket.inet_ntoa(data[8:12])
        elif opt == 0x02 and subopt == 0x01:
            info["device_type"] = _clean_ascii(data)
        elif opt == 0x02 and subopt == 0x02:
            info["station_name"] = _clean_ascii(data)
        elif opt == 0x02 and subopt == 0x03 and len(data) >= 4:
            vid, did = struct.unpack("!HH", data[:4])
            info["profinet_vendor_id"] = vid
            info["profinet_device_id"] = did
            if vid in PROFINET_VENDOR_IDS:
                info["vendor"], info["category"] = PROFINET_VENDOR_IDS[vid]
    return info if len(info) > 1 else None


def parse_enip_list_identity(payload: bytes) -> dict[str, Any] | None:
    """Parse an EtherNet/IP ListIdentity (0x0063) response."""
    if len(payload) < 26:
        return None
    cmd, length, _session, status, _ctx, _opts = struct.unpack("<HHII8sI", payload[:24])
    if cmd != 0x0063 or status != 0 or length < 2:
        return None
    end = min(len(payload), 24 + length)
    if end < 26:
        return None
    item_count = struct.unpack("<H", payload[24:26])[0]
    offset = 26
    for _ in range(min(item_count, 16)):
        if offset + 4 > end:
            break
        item_type, item_len = struct.unpack("<HH", payload[offset:offset + 4])
        offset += 4
        if offset + item_len > end:
            break
        item = payload[offset:offset + item_len]
        offset += item_len
        if item_type == 0x000C and len(item) >= 33:
            sin_addr = socket.inet_ntoa(item[6:10])
            sin_port = struct.unpack(">H", item[4:6])[0]
            vid, dev_type, prod_code = struct.unpack("<HHH", item[18:24])
            rev_maj, rev_min = item[24], item[25]
            _dev_status, serial = struct.unpack("<HI", item[26:32])
            name_len = item[32]
            pname = _clean_ascii(item[33:min(len(item), 33 + name_len)])
            out: dict[str, Any] = {
                "protocol": "EtherNet/IP CIP",
                "ip": sin_addr if sin_addr != "0.0.0.0" else "",
                "port": sin_port,
                "vendor_id": vid,
                "device_type_code": dev_type,
                "device_type": CIP_DEVICE_TYPES.get(dev_type, f"CIP Type {dev_type}"),
                "product_code": prod_code,
                "revision": f"{rev_maj}.{rev_min}",
                "serial": f"0x{serial:08X}",
                "product_name": pname,
                "station_name": pname,
            }
            if vid in CIP_VENDOR_IDS:
                out["vendor"], out["category"] = CIP_VENDOR_IDS[vid]
            return out
    return None


def parse_lldp(payload: bytes) -> dict[str, Any]:
    """Extract System Name, Description, Port ID, and Management IP from LLDP TLVs."""
    info: dict[str, Any] = {"protocol": "LLDP"}
    offset = 0
    while offset + 2 <= len(payload):
        hdr = struct.unpack("!H", payload[offset:offset + 2])[0]
        tlv_type = (hdr >> 9) & 0x7F
        tlv_len = hdr & 0x1FF
        offset += 2
        if tlv_type == 0:
            break
        if offset + tlv_len > len(payload):
            break
        val = payload[offset:offset + tlv_len]
        offset += tlv_len
        if tlv_type == 2 and len(val) > 1:
            info["port_id"] = _clean_ascii(val[1:])
        elif tlv_type == 5:
            info["station_name"] = _clean_ascii(val)
        elif tlv_type == 6:
            info["system_desc"] = _clean_ascii(val)[:120]
        elif tlv_type == 8 and len(val) >= 6:
            addr_len = val[0]
            if addr_len == 5 and val[1] == 1:
                info["ip"] = socket.inet_ntoa(val[2:6])
    return info


def parse_beckhoff_ads(payload: bytes) -> dict[str, Any] | None:
    """Parse Beckhoff TwinCAT UDP 48899 discovery response."""
    if len(payload) < 28 or payload[:4] != b"\x03\x66\x14\x71":
        return None
    netid = ".".join(str(b) for b in payload[16:22])
    tail = payload[24:]
    strings: list[str] = []
    cur = bytearray()
    for ch in tail:
        if 32 <= ch < 127:
            cur.append(ch)
        else:
            if len(cur) >= 3:
                strings.append(cur.decode("ascii"))
            cur = bytearray()
    if len(cur) >= 3:
        strings.append(cur.decode("ascii"))
    return {
        "protocol": "Beckhoff ADS",
        "vendor": "Beckhoff",
        "category": "PLC",
        "ams_net_id": netid,
        "station_name": strings[0] if strings else f"TwinCAT ({netid})",
        "device_type": " / ".join(strings[1:3]) if len(strings) > 1 else "TwinCAT Controller",
    }


def parse_slmp_response(payload: bytes) -> dict[str, Any] | None:
    """Parse Mitsubishi SLMP 3E binary response (subheader D0 00)."""
    if len(payload) < 11 or payload[:2] != b"\xd0\x00":
        return None
    data_len, end_code = struct.unpack("<HH", payload[7:11])
    if end_code != 0 or data_len < 2:
        return None
    end = min(len(payload), 11 + max(0, data_len - 2))
    data = payload[11:end]
    strings = _clean_ascii(data)
    return {
        "protocol": "Mitsubishi SLMP",
        "vendor": "Mitsubishi Electric",
        "category": "PLC",
        "device_type": strings[:60] if strings else "MELSEC CPU",
    }


def parse_dhcp_hostname(udp_payload: bytes) -> dict[str, Any]:
    """Extract Hostname (opt 12), Vendor Class (opt 60), Requested IP (opt 50) from BOOTP/DHCP."""
    out: dict[str, Any] = {}
    if len(udp_payload) < 244 or udp_payload[236:240] != b"\x63\x82\x53\x63":
        return out
    ciaddr = socket.inet_ntoa(udp_payload[12:16])
    yiaddr = socket.inet_ntoa(udp_payload[16:20])
    if ciaddr != "0.0.0.0":
        out["ip"] = ciaddr
    elif yiaddr != "0.0.0.0":
        out["ip"] = yiaddr
    offset = 240
    while offset < len(udp_payload):
        opt = udp_payload[offset]
        if opt == 255:
            break
        if opt == 0:
            offset += 1
            continue
        if offset + 1 >= len(udp_payload):
            break
        olen = udp_payload[offset + 1]
        if offset + 2 + olen > len(udp_payload):
            break
        val = udp_payload[offset + 2:offset + 2 + olen]
        offset += 2 + olen
        if opt == 12:
            out["station_name"] = _clean_ascii(val)
        elif opt == 50 and len(val) == 4 and "ip" not in out:
            out["ip"] = socket.inet_ntoa(val)
        elif opt == 60:
            out["device_type"] = _clean_ascii(val)[:60]
    return out


def parse_frame(frame: bytes, our_mac: bytes) -> dict[str, Any] | None:
    """Decode any Ethernet II frame (handling optional 802.1Q / 802.1ad VLAN tags and padding)."""
    if len(frame) < 14:
        return None
    src_mac_b = frame[6:12]
    if src_mac_b == our_mac or src_mac_b == b"\x00\x00\x00\x00\x00\x00":
        return None
    eth_type = struct.unpack("!H", frame[12:14])[0]
    l3_off = 14
    # Handle single 802.1Q or double QinQ VLAN tags cleanly
    for _ in range(2):
        if eth_type in (0x8100, 0x88A8) and len(frame) >= l3_off + 4:
            eth_type = struct.unpack("!H", frame[l3_off + 2:l3_off + 4])[0]
            l3_off += 4
        else:
            break

    src_mac = bytes_to_mac(src_mac_b)
    payload = frame[l3_off:]

    if eth_type == 0x0806 and len(payload) >= 28:
        op = struct.unpack("!H", payload[6:8])[0]
        sha = bytes_to_mac(payload[8:14])
        spa = socket.inet_ntoa(payload[14:18])
        tpa = socket.inet_ntoa(payload[24:28])
        if spa == "0.0.0.0":
            return {"kind": "arp_probe", "mac": sha, "ip": "", "target_ip": tpa, "source": "Passive ARP"}
        return {
            "kind": "arp",
            "op": op,
            "mac": sha,
            "ip": spa,
            "target_ip": tpa,
            "source": "ARP Reply" if op == 2 else "ARP Broadcast",
        }

    if eth_type == 0x8892:
        dcp = parse_profinet_dcp(payload)
        if dcp:
            return {"kind": "dcp", "mac": src_mac, "source": "PROFINET DCP", **dcp}
        return {"kind": "profinet_raw", "mac": src_mac, "ip": "", "source": "PROFINET Traffic"}

    if eth_type == 0x88CC:
        lldp = parse_lldp(payload)
        return {"kind": "lldp", "mac": src_mac, "source": "LLDP", **lldp}

    if eth_type == 0x0800 and len(payload) >= 20:
        ihl = (payload[0] & 0x0F) * 4
        total_len = struct.unpack("!H", payload[2:4])[0]
        if ihl < 20 or len(payload) < ihl:
            return None
        if total_len >= ihl:
            payload = payload[:min(len(payload), total_len)]
        ip_ttl = payload[8]
        proto = payload[9]
        src_ip = socket.inet_ntoa(payload[12:16])
        dst_ip = socket.inet_ntoa(payload[16:20])
        l4 = payload[ihl:]

        if proto == 1 and len(l4) >= 4:
            return {
                "kind": "icmp",
                "mac": src_mac,
                "ip": src_ip if src_ip != "0.0.0.0" else "",
                "ttl": ip_ttl,
                "icmp_type": l4[0],
                "icmp_code": l4[1],
                "source": "ICMP",
            }

        if proto == 6 and len(l4) >= 14:
            sp, dp = struct.unpack("!HH", l4[0:4])
            seq_num = struct.unpack("!I", l4[4:8])[0]
            ack_num = struct.unpack("!I", l4[8:12])[0]
            flags = l4[13]
            return {
                "kind": "tcp",
                "mac": src_mac,
                "ip": src_ip if src_ip != "0.0.0.0" else "",
                "ttl": ip_ttl,
                "src_port": sp,
                "dst_port": dp,
                "seq": seq_num,
                "ack": ack_num,
                "flags": flags,
                "source": "TCP",
            }

        if proto == 17 and len(l4) >= 8:
            sp, dp, ulen = struct.unpack("!HHH", l4[0:6])
            udp_end = min(len(l4), ulen) if ulen >= 8 else len(l4)
            udp_data = l4[8:udp_end]
            if sp == 44818 or dp == 44818:
                enip = parse_enip_list_identity(udp_data)
                if enip:
                    if not enip.get("ip") and src_ip != "0.0.0.0":
                        enip["ip"] = src_ip
                    return {"kind": "enip", "mac": src_mac, "ttl": ip_ttl, "source": "EtherNet/IP", **enip}
            if sp == 48899 or dp == 48899:
                ads = parse_beckhoff_ads(udp_data)
                if ads:
                    return {"kind": "ads", "mac": src_mac, "ip": src_ip, "ttl": ip_ttl, "source": "Beckhoff ADS", **ads}
            if sp in (45237, 45238, 5006, 5560, 5007):
                slmp = parse_slmp_response(udp_data)
                if slmp:
                    return {"kind": "slmp", "mac": src_mac, "ip": src_ip, "ttl": ip_ttl, "source": "Mitsubishi SLMP", **slmp}
            if sp in (67, 68) or dp in (67, 68):
                dhcp = parse_dhcp_hostname(udp_data)
                return {
                    "kind": "dhcp",
                    "mac": src_mac,
                    "ip": dhcp.get("ip") or (src_ip if src_ip != "0.0.0.0" else ""),
                    "ttl": ip_ttl,
                    "station_name": dhcp.get("station_name", ""),
                    "device_type": dhcp.get("device_type", ""),
                    "source": "DHCP/BOOTP",
                }
            if src_ip not in ("0.0.0.0", "255.255.255.255"):
                return {
                    "kind": "udp",
                    "mac": src_mac,
                    "ip": src_ip,
                    "dst_ip": dst_ip,
                    "ttl": ip_ttl,
                    "src_port": sp,
                    "dst_port": dp,
                    "source": f"UDP/{sp}",
                }

        if src_ip not in ("0.0.0.0", "255.255.255.255"):
            return {"kind": "ipv4", "mac": src_mac, "ip": src_ip, "ttl": ip_ttl, "source": "Passive IPv4"}

    return None
