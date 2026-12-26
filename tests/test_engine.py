"""Automated verification tests for Max Ip Finder engine, API, and edge cases."""

from __future__ import annotations

import json
import socket
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from engine import APP_NAME, APP_VERSION  # noqa: E402
from engine.net_adapters import _norm_mac, analyze_subnet_relation, list_adapters, read_posix_arp_table  # noqa: E402
from engine.npcap_layer import list_npcap_devices, npcap_status  # noqa: E402
from engine.oui_db import infer_category, lookup_mac_vendor, port_label  # noqa: E402
from engine.protocols import (  # noqa: E402
    build_arp_request,
    build_beckhoff_ads_discovery_payload,
    build_enip_list_identity_payload,
    build_profinet_dcp_identify_all,
    build_slmp_node_search_payloads,
    mac_to_bytes,
    parse_beckhoff_ads,
    parse_dhcp_hostname,
    parse_enip_list_identity,
    parse_frame,
    parse_lldp,
    parse_profinet_dcp,
    parse_slmp_response,
)
from engine.scanner import (  # noqa: E402
    ScanController,
    _pick_sender_ip_for_target,
    parse_custom_targets,
)


class TestProtocols(unittest.TestCase):
    def test_enip_list_identity_preserves_product_name(self) -> None:
        pname = b"1769-L33ER/A LOGIX5333ER"
        item = (
            struct.pack("<H", 1)  # encap version
            + struct.pack(">HH", 2, 44818)  # AF_INET, port
            + socket.inet_aton("192.168.1.10")
            + b"\x00" * 8  # sin_zero
            + struct.pack("<HHH", 1, 14, 152)  # Rockwell, PLC, prod_code
            + bytes([32, 11])  # rev 32.11
            + struct.pack("<HI", 0x0030, 0x1234ABCD)  # status, serial
            + bytes([len(pname)])
            + pname
            + b"\x03"  # state
        )
        hdr = struct.pack("<HHII8sI", 0x0063, 2 + 4 + len(item), 0, 0, b"MAXIPFND", 0)
        pkt = hdr + struct.pack("<HHH", 1, 0x000C, len(item)) + item
        parsed = parse_enip_list_identity(pkt)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["ip"], "192.168.1.10")
        self.assertEqual(parsed["vendor"], "Rockwell / Allen-Bradley")
        self.assertEqual(parsed["category"], "PLC")
        self.assertEqual(parsed["product_name"], "1769-L33ER/A LOGIX5333ER")
        self.assertEqual(parsed["station_name"], "1769-L33ER/A LOGIX5333ER")
        self.assertEqual(parsed["revision"], "32.11")
        self.assertEqual(parsed["serial"], "0x1234ABCD")

    def test_profinet_dcp_identify_response(self) -> None:
        name = b"plc-line1"
        name_blk = struct.pack("!BBH", 0x02, 0x02, 2 + len(name)) + b"\x00\x00" + name + (b"\x00" if len(name) & 1 else b"")
        ip_data = socket.inet_aton("192.168.0.1") + socket.inet_aton("255.255.255.0") + socket.inet_aton("0.0.0.0")
        ip_blk = struct.pack("!BBH", 0x01, 0x02, 2 + len(ip_data)) + b"\x00\x00" + ip_data
        id_blk = struct.pack("!BBH", 0x02, 0x03, 6) + b"\x00\x00" + struct.pack("!HH", 0x002A, 0x010D)
        body = name_blk + ip_blk + id_blk
        hdr = struct.pack("!HBBIHH", 0xFEFF, 0x05, 0x01, 0x1234, 0, len(body))
        parsed = parse_profinet_dcp(hdr + body)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["vendor"], "Siemens")
        self.assertEqual(parsed["station_name"], "plc-line1")
        self.assertEqual(parsed["ip"], "192.168.0.1")

    def test_slmp_response_parsing(self) -> None:
        data = b"FX5U-32MT/ES"
        dlen = 2 + len(data)
        pkt = b"\xd0\x00\x00\xff\xff\x03\x00" + struct.pack("<HH", dlen, 0) + data
        parsed = parse_slmp_response(pkt)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["vendor"], "Mitsubishi Electric")
        self.assertIn("FX5U", parsed["device_type"])

    def test_beckhoff_ads_response_parsing(self) -> None:
        pkt = b"\x03\x66\x14\x71" + b"\x00" * 12 + bytes([5, 10, 20, 30, 1, 1]) + b"\x00\x00CX-5140\x00TwinCAT 3\x00"
        parsed = parse_beckhoff_ads(pkt)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["ams_net_id"], "5.10.20.30.1.1")
        self.assertEqual(parsed["station_name"], "CX-5140")

    def test_truncated_packets_never_crash(self) -> None:
        self.assertIsNone(parse_profinet_dcp(b"\xfe\xff\x05\x01" + b"\x00" * 8 + b"\x02\x02\xff\xff"))
        self.assertIsNone(parse_enip_list_identity(b"\x63\x00\xff\x00" + b"\x00" * 24))
        self.assertIsNone(parse_slmp_response(b"\xd0\x00\x00\xff\xff\x03\x00\x01\x00\x00\x00"))
        self.assertIsNone(parse_beckhoff_ads(b"\x03\x66\x14\x71short"))
        self.assertEqual(parse_lldp(b"\x04\xff" + b"x"), {"protocol": "LLDP"})
        dhcp_trunc = b"\x00" * 236 + b"\x63\x82\x53\x63" + b"\x0c\xffabc"
        self.assertEqual(parse_dhcp_hostname(dhcp_trunc), {})

    def test_vlan_tagged_arp_frame(self) -> None:
        src_mac = mac_to_bytes("94:A4:B5:11:22:33")
        our_mac = mac_to_bytes("00:11:22:33:44:55")
        arp = (
            struct.pack("!HHBBH", 1, 0x0800, 6, 4, 2)
            + src_mac
            + socket.inet_aton("192.168.3.250")
            + our_mac
            + socket.inet_aton("192.168.3.249")
        )
        eth = our_mac + src_mac + struct.pack("!HHH", 0x8100, 10, 0x0806)
        parsed = parse_frame(eth + arp, our_mac)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["kind"], "arp")
        self.assertEqual(parsed["mac"], "94:A4:B5:11:22:33")
        self.assertEqual(parsed["ip"], "192.168.3.250")

    def test_builders_produce_valid_lengths(self) -> None:
        mac = mac_to_bytes("AA:BB:CC:DD:EE:FF")
        self.assertGreaterEqual(len(build_arp_request(mac, "192.168.3.249", "192.168.3.250")), 42)
        self.assertGreaterEqual(len(build_profinet_dcp_identify_all(mac)), 26)
        self.assertEqual(len(build_enip_list_identity_payload()), 24)
        self.assertEqual(len(build_slmp_node_search_payloads()), 2)
        self.assertGreaterEqual(len(build_beckhoff_ads_discovery_payload("192.168.3.1")), 28)


class TestScannerAndSubnets(unittest.TestCase):
    def test_parse_custom_targets(self) -> None:
        self.assertEqual(len(parse_custom_targets("192.168.1.0/24")), 254)
        self.assertEqual(parse_custom_targets("192.168.1.1 - 192.168.1.3"), ["192.168.1.1", "192.168.1.2", "192.168.1.3"])
        self.assertEqual(parse_custom_targets("10.0.0.5-7"), ["10.0.0.5", "10.0.0.6", "10.0.0.7"])
        self.assertEqual(parse_custom_targets("10.0.0.10, 10.0.0.10; 10.0.0.11"), ["10.0.0.10", "10.0.0.11"])
        with self.assertRaises(ValueError):
            parse_custom_targets("192.168.1.1-")
        with self.assertRaises(ValueError):
            parse_custom_targets("10.0.0.0/8")

    def test_sender_ip_avoids_gateways_and_known_hosts(self) -> None:
        self.assertEqual(_pick_sender_ip_for_target("192.168.3.250", "192.168.3.100", "192.168.3.0/24"), "192.168.3.100")
        self.assertEqual(_pick_sender_ip_for_target("192.168.3.250", "10.0.0.5", "10.0.0.0/24", {"192.168.3.249"}), "192.168.3.248")

    def test_duplicate_ip_and_mac_merge(self) -> None:
        ctrl = ScanController(notes_enabled=False)
        ctrl._upsert_device("", "192.168.1.10", "EtherNet/IP", {"vendor": "Rockwell / Allen-Bradley", "product_name": "PowerFlex 525", "category": "Drive"})
        ctrl._upsert_device("00:1D:9C:11:22:33", "192.168.1.10", "ARP Reply", {"ping_ms": 1.2})
        devs = ctrl.get_state()["devices"]
        self.assertEqual(len(devs), 1)
        d = devs[0]
        self.assertEqual(d["mac"], "00:1D:9C:11:22:33")
        self.assertEqual(d["ip"], "192.168.1.10")
        self.assertEqual(d["station_name"], "PowerFlex 525")
        self.assertEqual(d["category"], "Drive")
        self.assertEqual(d["ping_ms"], 1.2)
        self.assertIn("EtherNet/IP", d["sources"])
        self.assertIn("ARP Reply", d["sources"])

        # Subsequent IP-only update must NOT spawn a duplicate
        ctrl._upsert_device("", "192.168.1.10", "UDP/44818", None)
        self.assertEqual(len(ctrl.get_state()["devices"]), 1)

    def test_subnet_relation_conflict_and_apipa(self) -> None:
        eth = {"id": "Ethernet", "name": "Ethernet", "ip": "10.0.0.5", "cidr": "10.0.0.0/24", "is_up": True}
        wifi = {"id": "WiFi", "name": "WiFi", "ip": "192.168.1.50", "cidr": "192.168.1.0/24", "is_up": True}
        rel_conf = analyze_subnet_relation("192.168.1.10", eth, [eth, wifi])
        self.assertEqual(rel_conf["status"], "conflict")
        self.assertEqual(rel_conf["conflict_adapter"], "WiFi")

        rel_apipa = analyze_subnet_relation("169.254.12.34", eth, [eth])
        self.assertEqual(rel_apipa["suggested_mask"], "255.255.0.0")
        self.assertEqual(rel_apipa["suggested_prefixlen"], 16)

        eth_noip = {"id": "Ethernet", "name": "Ethernet", "ip": "", "cidr": "", "is_up": True}
        self.assertEqual(analyze_subnet_relation("192.168.3.250", eth_noip, [eth_noip])["status"], "no_pc_ip")

    def test_oui_and_category_inference(self) -> None:
        v, c, ind = lookup_mac_vendor("94:A4:B5:11:22:33")
        self.assertEqual((v, c, ind), ("Mitsubishi Electric", "PLC", True))
        self.assertEqual(infer_category("Device", [8193]), "Robot")
        self.assertEqual(infer_category("Device", [5562]), "PLC")
        self.assertEqual(port_label(5562)[0], "MELSOFT (Mitsubishi)")

    def test_persistent_notes_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_dir = Path(tmp)
            with mock.patch("engine.scanner.get_user_data_dir", return_value=fake_dir):
                c1 = ScanController(notes_enabled=True)
                c1._upsert_device("94:A4:B5:AA:BB:CC", "192.168.3.250", "ARP Reply")
                c1.set_note("94:A4:B5:AA:BB:CC", "Packaging Line FX5U")
                c2 = ScanController(notes_enabled=True)
                c2._upsert_device("94:A4:B5:AA:BB:CC", "192.168.3.250", "ARP Reply")
                self.assertEqual(c2.get_state()["devices"][0]["note"], "Packaging Line FX5U")

    def test_verify_device_merges_discovered_mac_in_fallback(self) -> None:
        ctrl = ScanController(notes_enabled=False)
        ctrl._upsert_device("", "192.168.31.50", "EtherNet/IP", {"vendor": "Mitsubishi Electric"})
        fake_adapter = {"id": "WiFi", "name": "WiFi", "ip": "192.168.31.100", "cidr": "192.168.31.0/24", "has_npcap": False, "is_up": True, "mac": "80:32:53:00:00:01"}
        with mock.patch("engine.scanner.IS_WINDOWS", True), \
             mock.patch.object(ctrl, "_find_adapter", return_value=(fake_adapter, [fake_adapter])), \
             mock.patch("engine.scanner.send_arp_probe", return_value=("94:A4:B5:99:88:77", 1.8)), \
             mock.patch("engine.scanner.socket.socket") as mock_sock:
            mock_sock.return_value.connect.side_effect = OSError("closed")
            res = ctrl.verify_device("IP:192.168.31.50", "WiFi")
        self.assertTrue(res["ok"])
        devs = ctrl.get_state()["devices"]
        self.assertEqual(len(devs), 1)
        self.assertEqual(devs[0]["key"], "94:A4:B5:99:88:77")
        self.assertEqual(devs[0]["mac"], "94:A4:B5:99:88:77")
        self.assertEqual(devs[0]["ping_ms"], 1.8)

    def test_verify_device_posix_fallback_merges_mac_and_rtt(self) -> None:
        ctrl = ScanController(notes_enabled=False)
        ctrl._upsert_device("", "192.168.31.50", "EtherNet/IP", {"vendor": "Mitsubishi Electric"})
        fake_adapter = {"id": "en5", "name": "en5", "ip": "192.168.31.100", "cidr": "192.168.31.0/24", "has_npcap": False, "is_up": True, "mac": "80:32:53:00:00:01"}
        with mock.patch("engine.scanner.IS_WINDOWS", False), \
             mock.patch.object(ctrl, "_find_adapter", return_value=(fake_adapter, [fake_adapter])), \
             mock.patch("engine.scanner.ping_once_posix", return_value=2.4), \
             mock.patch("engine.scanner.read_posix_arp_table", return_value={"192.168.31.50": "94:A4:B5:99:88:77"}), \
             mock.patch("engine.scanner.socket.socket") as mock_sock:
            mock_sock.return_value.connect.side_effect = OSError("closed")
            res = ctrl.verify_device("IP:192.168.31.50", "en5")
        self.assertTrue(res["ok"])
        devs = ctrl.get_state()["devices"]
        self.assertEqual(len(devs), 1)
        self.assertEqual(devs[0]["key"], "94:A4:B5:99:88:77")
        self.assertEqual(devs[0]["ping_ms"], 2.4)

    def test_macos_mac_normalization_and_arp_parsing(self) -> None:
        self.assertEqual(_norm_mac("8:0:6:11:22:3"), "08:00:06:11:22:03")
        self.assertEqual(_norm_mac("94-a4-b5-aa-bb-cc"), "94:A4:B5:AA:BB:CC")
        sample = (
            "? (192.168.1.10) at 8:0:6:11:22:3 on en5 ifscope [ethernet]\n"
            "? (192.168.1.20) at (incomplete) on en5 ifscope [ethernet]\n"
            "? (192.168.31.1) at 04:68:74:8c:c3:01 on en0 ifscope [ethernet]\n"
        )
        fake_res = mock.Mock(stdout=sample)
        with mock.patch("engine.net_adapters.IS_WINDOWS", False), \
             mock.patch("engine.net_adapters.subprocess.run", return_value=fake_res):
            parsed = read_posix_arp_table("en5")
        self.assertEqual(parsed, {"192.168.1.10": "08:00:06:11:22:03"})

    def test_devices_sorted_by_ip_without_segregation(self) -> None:
        ctrl = ScanController(notes_enabled=False)
        ctrl._upsert_device("94:A4:B5:00:00:03", "192.168.3.250", "ARP Reply")
        ctrl._upsert_device("AA:BB:CC:00:00:01", "192.168.1.5", "ARP Reply")
        ctrl._upsert_device("08:00:06:00:00:02", "192.168.2.10", "PROFINET DCP")
        ctrl._upsert_device("AA:BB:CC:00:00:04", "", "ARP Probe (No IP yet)")
        ips = [d["ip"] for d in ctrl.get_state()["devices"]]
        self.assertEqual(ips, ["192.168.1.5", "192.168.2.10", "192.168.3.250", ""])

    def test_live_adapter_and_npcap_status(self) -> None:
        devs = list_npcap_devices()
        st = npcap_status(devs)
        adapters = list_adapters(devs)
        self.assertIn("mode_label", st)
        self.assertIn("restricted", st)
        self.assertGreaterEqual(len(adapters), 1)
        self.assertEqual(APP_NAME, "Max Ip Finder")
        self.assertEqual(APP_VERSION, "1.0.0")


if __name__ == "__main__":
    unittest.main(verbosity=2)
