package com.maxengineering.maxipfinder

import org.json.JSONArray
import org.json.JSONObject
import java.net.Inet4Address
import java.net.InetAddress

data class PortDef(val port: Int, val label: String, val category: String)
data class DefaultIpEntry(val brand: String, val models: String, val ip: String, val mask: String, val protocols: String)

object OuiDb {
    val INDUSTRIAL_OUIS: Map<String, Pair<String, String>> = mapOf(
        // Mitsubishi Electric
        "94:A4:B5" to ("Mitsubishi Electric" to "PLC"),
        "00:26:92" to ("Mitsubishi Electric" to "PLC"),
        "38:E0:8E" to ("Mitsubishi Electric" to "PLC"),
        "58:52:8A" to ("Mitsubishi Electric" to "PLC"),
        "10:4B:46" to ("Mitsubishi Electric" to "PLC"),
        "28:E9:8E" to ("Mitsubishi Electric" to "PLC"),
        "30:BE:3B" to ("Mitsubishi Electric" to "PLC"),
        // Siemens
        "08:00:06" to ("Siemens" to "PLC"),
        "00:01:E3" to ("Siemens" to "PLC"),
        "00:0B:A3" to ("Siemens" to "PLC"),
        "00:0E:8C" to ("Siemens" to "PLC"),
        "00:1B:1B" to ("Siemens" to "PLC"),
        "00:1C:06" to ("Siemens" to "PLC"),
        "28:63:36" to ("Siemens" to "PLC"),
        "AC:64:17" to ("Siemens" to "PLC"),
        "E0:DC:A0" to ("Siemens" to "PLC"),
        // Rockwell / Allen-Bradley
        "00:00:BC" to ("Rockwell / Allen-Bradley" to "PLC"),
        "00:1D:9C" to ("Rockwell / Allen-Bradley" to "PLC"),
        "08:61:95" to ("Rockwell / Allen-Bradley" to "PLC"),
        "18:4C:08" to ("Rockwell / Allen-Bradley" to "PLC"),
        "34:C0:F9" to ("Rockwell / Allen-Bradley" to "PLC"),
        "E4:90:69" to ("Rockwell / Allen-Bradley" to "PLC"),
        "F4:54:33" to ("Rockwell / Allen-Bradley" to "PLC"),
        // Schneider Electric
        "00:00:54" to ("Schneider Electric" to "PLC"),
        "00:00:6C" to ("Schneider Electric" to "PLC"),
        "00:03:74" to ("Schneider Electric" to "PLC"),
        "00:04:17" to ("Schneider Electric" to "PLC"),
        "00:05:21" to ("Schneider Electric" to "PLC"),
        "00:11:00" to ("Schneider Electric" to "PLC"),
        "9C:0E:51" to ("Schneider Electric" to "PLC"),
        // ABB, Omron, Beckhoff, Yokogawa, Honeywell, Emerson, GE
        "00:00:23" to ("ABB" to "DCS"),
        "00:00:0A" to ("Omron" to "PLC"),
        "3C:F7:D1" to ("Omron" to "PLC"),
        "80:B5:C6" to ("Omron" to "PLC"),
        "00:01:05" to ("Beckhoff" to "PLC"),
        "00:00:64" to ("Yokogawa" to "DCS"),
        "00:22:6A" to ("Honeywell" to "DCS"),
        "00:40:84" to ("Honeywell" to "DCS"),
        "00:30:AF" to ("Honeywell" to "DCS"),
        "00:00:81" to ("Honeywell" to "DCS"),
        "00:09:F5" to ("Emerson" to "DCS"),
        "00:40:03" to ("Emerson" to "DCS"),
        "10:3A:5D" to ("Emerson" to "DCS"),
        "00:09:91" to ("GE / Emerson" to "PLC"),
        // Delta, Yaskawa, FANUC, Danfoss, SEW, Lenze, KUKA
        "00:06:6E" to ("Delta Electronics" to "PLC"),
        "00:18:23" to ("Delta Electronics" to "PLC"),
        "20:F8:5E" to ("Delta Electronics" to "PLC"),
        "00:20:B5" to ("Yaskawa" to "Drive"),
        "00:E0:E4" to ("FANUC" to "Robot"),
        "00:07:68" to ("Danfoss Drives" to "Drive"),
        "00:1B:08" to ("Danfoss Drives" to "Drive"),
        "00:0F:69" to ("SEW-Eurodrive" to "Drive"),
        "00:0A:86" to ("Lenze" to "Drive"),
        "00:60:C8" to ("KUKA Robotics" to "Robot"),
        // Phoenix, WAGO, Festo, ifm, Cognex, SICK, Weintek, Red Lion, Moxa, Hirschmann, Advantech
        "00:A0:45" to ("Phoenix Contact" to "PLC"),
        "A8:74:1D" to ("Phoenix Contact" to "PLC"),
        "CC:CC:EA" to ("Phoenix Contact" to "PLC"),
        "00:30:DE" to ("WAGO" to "I/O"),
        "00:0E:F0" to ("Festo" to "I/O"),
        "00:02:01" to ("ifm electronic" to "I/O"),
        "74:73:1D" to ("ifm electronic" to "I/O"),
        "00:D0:24" to ("Cognex" to "Vision"),
        "00:06:77" to ("SICK" to "Vision"),
        "00:0C:26" to ("Weintek" to "HMI"),
        "00:60:DA" to ("Red Lion" to "HMI"),
        "00:A0:1D" to ("Red Lion" to "HMI"),
        "00:07:AF" to ("Red Lion" to "HMI"),
        "00:13:47" to ("Red Lion" to "HMI"),
        "00:05:E4" to ("Red Lion" to "HMI"),
        "00:90:E8" to ("Moxa" to "Network"),
        "00:80:63" to ("Hirschmann / Belden" to "Network"),
        "64:60:38" to ("Hirschmann / Belden" to "Network"),
        "EC:74:BA" to ("Hirschmann / Belden" to "Network"),
        "00:D0:C9" to ("Advantech" to "I/O"),
        "74:FE:48" to ("Advantech" to "I/O"),
        // Routers, Switches, Wi-Fi, Cameras, SBCs & IT Hardware (verified IEEE MA-L prefixes)
        "04:68:74" to ("Cloud Network Technology" to "Network"),
        "00:9E:C8" to ("Xiaomi" to "Network"),
        "00:C3:0A" to ("Xiaomi" to "Network"),
        "00:EC:0A" to ("Xiaomi" to "Network"),
        "04:10:6B" to ("Xiaomi" to "Network"),
        "28:6C:07" to ("Xiaomi" to "Network"),
        "CC:EB:5E" to ("Xiaomi" to "Network"),
        "00:31:92" to ("TP-Link" to "Network"),
        "00:1D:0F" to ("TP-Link" to "Network"),
        "64:70:02" to ("TP-Link" to "Network"),
        "00:0C:42" to ("MikroTik" to "Network"),
        "08:55:31" to ("MikroTik" to "Network"),
        "18:FD:74" to ("MikroTik" to "Network"),
        "24:D9:76" to ("MikroTik" to "Network"),
        "64:D1:54" to ("MikroTik" to "Network"),
        "E4:8D:8C" to ("MikroTik" to "Network"),
        "00:15:6D" to ("Ubiquiti" to "Network"),
        "00:27:22" to ("Ubiquiti" to "Network"),
        "04:18:D6" to ("Ubiquiti" to "Network"),
        "60:22:32" to ("Ubiquiti" to "Network"),
        "68:72:51" to ("Ubiquiti" to "Network"),
        "94:2A:6F" to ("Ubiquiti" to "Network"),
        "00:00:0C" to ("Cisco" to "Network"),
        "40:06:D5" to ("Cisco" to "Network"),
        "00:04:0F" to ("ASUS" to "Network"),
        "00:0C:6E" to ("ASUS" to "Network"),
        "00:17:31" to ("ASUS" to "Network"),
        "00:09:5B" to ("Netgear" to "Network"),
        "00:14:6C" to ("Netgear" to "Network"),
        "00:1E:2A" to ("Netgear" to "Network"),
        "E0:46:EE" to ("Netgear" to "Network"),
        "00:05:5D" to ("D-Link" to "Network"),
        "00:0D:88" to ("D-Link" to "Network"),
        "00:13:46" to ("D-Link" to "Network"),
        "BC:22:28" to ("D-Link" to "Network"),
        "D8:3A:DD" to ("Raspberry Pi" to "Device"),
        "B8:27:EB" to ("Raspberry Pi" to "Device"),
        "D4:8A:FC" to ("Espressif" to "I/O"),
        "E4:65:B8" to ("Espressif" to "I/O"),
        "18:80:25" to ("Hikvision" to "Vision"),
        "54:8C:81" to ("Hikvision" to "Vision"),
        "24:48:45" to ("Hikvision" to "Vision"),
        "BC:AD:28" to ("Hikvision" to "Vision"),
        "0C:75:D2" to ("Hikvision" to "Vision"),
        "74:C9:29" to ("Dahua" to "Vision"),
        "B8:A4:4F" to ("Axis Communications" to "Vision"),
        "00:1E:C2" to ("Apple" to "Device"),
        "A4:FC:14" to ("Apple" to "Device"),
        "A8:1A:F1" to ("Apple" to "Device"),
        "CC:08:FA" to ("Apple" to "Device"),
        "90:9B:6F" to ("Apple" to "Device"),
        "74:73:B4" to ("Apple" to "Device"),
        "B4:40:A4" to ("Apple" to "Device"),
        "48:B8:A3" to ("Apple" to "Device"),
        "F4:DB:E3" to ("Apple" to "Device"),
        "00:13:02" to ("Intel" to "Device"),
        "E4:C7:67" to ("Intel" to "Device"),
        "E0:D4:E8" to ("Intel" to "Device"),
        "3C:D9:2B" to ("HP" to "Device"),
        "9C:8E:99" to ("HP" to "Device"),
        "64:4E:D7" to ("HP" to "Device"),
    )

    val CIP_VENDOR_IDS: Map<Int, String> = mapOf(
        1 to "Rockwell / Allen-Bradley",
        2 to "Namco Controls",
        7 to "Honeywell",
        10 to "Parker Hannifin",
        11 to "Rockwell Automation / Reliance",
        12 to "ABB / Baldor",
        19 to "Schneider Electric / Modicon",
        21 to "Lenze",
        23 to "Festo",
        24 to "Mitsubishi Electric",
        26 to "ABB Robotics",
        28 to "FANUC Robotics",
        30 to "SICK",
        34 to "Siemens",
        39 to "Phoenix Contact",
        40 to "WAGO",
        43 to "Omron",
        44 to "Yaskawa",
        47 to "Beckhoff",
        48 to "Turck",
        50 to "Festo",
        58 to "ABB Drives",
        60 to "Banner Engineering",
        75 to "Danfoss Drives",
        90 to "SEW-Eurodrive",
        100 to "Cognex",
        108 to "Red Lion",
        144 to "Keyence",
        170 to "Delta Electronics",
        256 to "ifm electronic",
        283 to "B&R Automation",
        345 to "Moxa",
        413 to "KUKA Robotics",
        480 to "Emerson",
        678 to "Yokogawa",
        808 to "Advantech",
    )

    val CIP_DEVICE_TYPES: Map<Int, String> = mapOf(
        0 to "Generic Device",
        2 to "AC Drive",
        3 to "Motor Overload",
        4 to "Limit Switch",
        6 to "Discrete I/O",
        7 to "General Purpose Discrete I/O",
        12 to "Communications Adapter",
        14 to "Programmable Logic Controller",
        16 to "Position Controller",
        24 to "HMI",
        27 to "Pneumatic Valve",
        33 to "Contactor",
        35 to "Safety Discrete I/O",
        37 to "DC Drive",
        38 to "Soft Starter",
        40 to "Encoder",
        43 to "Generic CIP Device",
        44 to "Managed Ethernet Switch",
    )

    val INDUSTRIAL_TCP_PORTS: List<PortDef> = listOf(
        PortDef(102, "S7comm/ISO-TSAP", "PLC"),
        PortDef(502, "Modbus/TCP", "PLC"),
        PortDef(5562, "MELSOFT (Mitsubishi)", "PLC"),
        PortDef(5007, "SLMP/MC-3E", "PLC"),
        PortDef(5002, "MC-Protocol", "PLC"),
        PortDef(5001, "MC-Protocol", "PLC"),
        PortDef(5000, "SLMP/MC", "PLC"),
        PortDef(44818, "EtherNet/IP", "PLC"),
        PortDef(4840, "OPC UA", "DCS"),
        PortDef(48898, "Beckhoff ADS", "PLC"),
        PortDef(9600, "Omron FINS", "PLC"),
        PortDef(8193, "FANUC FOCAS", "Robot"),
        PortDef(18245, "GE SRTP", "PLC"),
        PortDef(1962, "PCWorx (Phoenix)", "PLC"),
        PortDef(2455, "CODESYS v2", "PLC"),
        PortDef(1217, "CODESYS", "PLC"),
        PortDef(12289, "Yokogawa PC-Link", "DCS"),
        PortDef(20000, "DNP3", "DCS"),
        PortDef(2404, "IEC 60870-5-104", "DCS"),
        PortDef(47808, "BACnet", "DCS"),
        PortDef(34964, "PROFINET CM", "PLC"),
        PortDef(80, "HTTP Web", "Device"),
        PortDef(443, "HTTPS Web", "Device"),
        PortDef(8080, "HTTP-Alt", "Device"),
        PortDef(8443, "HTTPS-Alt", "Device"),
        PortDef(53, "DNS", "Network"),
        PortDef(554, "RTSP Camera", "Vision"),
        PortDef(1883, "MQTT IoT", "I/O"),
        PortDef(5357, "WSDAPI (Win)", "Device"),
        PortDef(9100, "JetDirect Printer", "Device"),
        PortDef(21, "FTP", "Device"),
        PortDef(23, "Telnet", "Device"),
        PortDef(22, "SSH", "Device"),
        PortDef(5900, "VNC (HMI)", "HMI"),
        PortDef(3389, "RDP", "Device"),
        PortDef(49152, "HMI/OPC", "HMI"),
    )

    // Fast high-signal probe list used during Quick Find on Android (no raw L2 ARP available)
    val FAST_SWEEP_PORTS: IntArray = intArrayOf(80, 443, 502, 102, 44818, 5562, 5007, 4840, 22, 5900)

    private val PORT_MAP: Map<Int, PortDef> = INDUSTRIAL_TCP_PORTS.associateBy { it.port }

    val FACTORY_DEFAULTS: List<DefaultIpEntry> = listOf(
        DefaultIpEntry("Mitsubishi Electric", "FX5U / iQ-F / iQ-R / Q", "192.168.3.250", "255.255.255.0", "MELSOFT 5562, SLMP 5007/45237"),
        DefaultIpEntry("Siemens", "S7-1200 / S7-1500 / SINAMICS", "192.168.0.1", "255.255.255.0", "PROFINET DCP, S7comm 102"),
        DefaultIpEntry("Rockwell / Allen-Bradley", "CompactLogix / ControlLogix / PowerFlex", "192.168.1.1 (BOOTP/DHCP)", "255.255.255.0", "EtherNet/IP 44818"),
        DefaultIpEntry("Schneider Electric", "Modicon M241/M262/M340/M580 / Altivar", "192.168.100.1 / 192.168.1.10", "255.255.255.0", "Modbus 502, EtherNet/IP 44818"),
        DefaultIpEntry("ABB", "AC500 / ACS580 / ACS880", "192.168.1.254 / 192.168.0.10", "255.255.255.0", "Modbus 502, EtherNet/IP 44818"),
        DefaultIpEntry("Omron", "NJ / NX / CJ2 / CP2E", "192.168.250.1", "255.255.255.0", "FINS 9600, EtherNet/IP 44818"),
        DefaultIpEntry("Beckhoff", "CX / TwinCAT IPC", "DHCP / 169.254.x.x", "255.255.0.0", "ADS UDP 48899 / TCP 48898"),
        DefaultIpEntry("Delta Electronics", "AS / DVP-SE / C2000", "192.168.1.5", "255.255.255.0", "Modbus 502, EtherNet/IP 44818"),
        DefaultIpEntry("Yaskawa", "MP3300 / GA700 / Sigma-7", "192.168.1.1 / 192.168.1.20", "255.255.255.0", "Modbus 502, EtherNet/IP 44818"),
        DefaultIpEntry("FANUC", "30i/31i CNC / R-30iB Robot", "192.168.1.1", "255.255.255.0", "FOCAS 8193, EtherNet/IP 44818"),
        DefaultIpEntry("Danfoss Drives", "VLT / VACON FC Series", "192.168.1.10 / DHCP", "255.255.255.0", "Modbus 502, EtherNet/IP"),
        DefaultIpEntry("SEW-Eurodrive", "MOVIDRIVE / MOVITRAC", "192.168.10.4", "255.255.255.0", "PROFINET, EtherNet/IP, Modbus 502"),
        DefaultIpEntry("Yokogawa", "CENTUM VP / FA-M3", "172.16.x.x / 192.168.1.1", "255.255.0.0", "PC-Link 12289, Modbus 502"),
        DefaultIpEntry("Honeywell", "ControlEdge / Experion C300", "192.168.1.1 / 10.x.x.x", "255.255.255.0", "Modbus 502, OPC UA 4840"),
        DefaultIpEntry("Emerson", "DeltaV / Ovation / PACSystems", "10.4.x.x / 192.168.0.100", "255.255.255.0", "SRTP 18245, OPC UA 4840, Modbus 502"),
        DefaultIpEntry("Phoenix Contact", "PLCnext / ILC / FL Switch", "192.168.1.10 / 192.168.0.2", "255.255.255.0", "PCWorx 1962, OPC UA 4840"),
        DefaultIpEntry("WAGO", "PFC100 / PFC200 / 750-8xx", "192.168.1.17", "255.255.255.0", "CODESYS 2455, Modbus 502, HTTP 80"),
        DefaultIpEntry("Moxa", "EDS Switch / NPort Gateway", "192.168.127.253 / .254", "255.255.255.0", "HTTP 80, Telnet 23, SNMP 161"),
        DefaultIpEntry("Keyence / Cognex / SICK", "Vision / Readers / Safety", "192.168.0.10 / 192.168.1.10", "255.255.255.0", "EtherNet/IP 44818, PROFINET"),
        DefaultIpEntry("Weintek / Red Lion", "HMI / Protocol Converter", "192.168.1.100 / 192.168.0.20", "255.255.255.0", "VNC 5900, HTTP 80, Modbus 502"),
    )

    fun portLabel(port: Int): Pair<String, String> {
        val d = PORT_MAP[port]
        return if (d != null) d.label to d.category else "TCP/$port" to "Device"
    }

    fun lookupMacVendor(mac: String): Triple<String, String, Boolean> {
        if (mac.isBlank()) return Triple("Unknown", "Device", false)
        val norm = normalizeMac(mac)
        if (norm.length < 8) return Triple("Unknown", "Device", false)
        val prefix = norm.substring(0, 8)
        INDUSTRIAL_OUIS[prefix]?.let { return Triple(it.first, it.second, true) }
        val firstByte = prefix.substring(0, 2).toIntOrNull(16)
        if (firstByte != null && (firstByte and 0x02) != 0) {
            return Triple("Randomized / Private MAC", "Device", false)
        }
        return Triple("Unknown Vendor", "Device", false)
    }

    fun normalizeMac(mac: String): String {
        val clean = mac.trim().replace("-", ":")
        val parts = clean.split(":")
        if (parts.size != 6) return ""
        return try {
            parts.joinToString(":") { "%02X".format(it.toInt(16) and 0xFF) }
        } catch (_: NumberFormatException) {
            ""
        }
    }

    fun referenceJson(): JSONObject {
        val defaults = JSONArray()
        for (d in FACTORY_DEFAULTS) {
            defaults.put(JSONObject().apply {
                put("brand", d.brand)
                put("models", d.models)
                put("ip", d.ip)
                put("mask", d.mask)
                put("protocols", d.protocols)
            })
        }
        val ports = JSONArray()
        for (p in INDUSTRIAL_TCP_PORTS) {
            ports.put(JSONObject().apply {
                put("port", p.port)
                put("label", p.label)
                put("category", p.category)
            })
        }
        return JSONObject().apply {
            put("factory_defaults", defaults)
            put("oui_count", INDUSTRIAL_OUIS.size)
            put("ports", ports)
        }
    }

    fun ipToLong(ip: String): Long {
        val parts = ip.split(".")
        if (parts.size != 4) return 0xFFFFFFFFL
        var acc = 0L
        for (p in parts) {
            val v = p.toLongOrNull() ?: return 0xFFFFFFFEL
            if (v !in 0L..255L) return 0xFFFFFFFEL
            acc = (acc shl 8) or v
        }
        return acc
    }

    fun longToIp(v: Long): String {
        return "${(v ushr 24) and 0xFF}.${(v ushr 16) and 0xFF}.${(v ushr 8) and 0xFF}.${v and 0xFF}"
    }

    fun parseIpv4Strict(s: String): Long {
        val parts = s.trim().split(".")
        if (parts.size != 4) throw IllegalArgumentException("Invalid IPv4 address: $s")
        var acc = 0L
        for (p in parts) {
            if (p.isEmpty()) throw IllegalArgumentException("Invalid IPv4 address: $s")
            val v = p.toIntOrNull() ?: throw IllegalArgumentException("Invalid IPv4 address: $s")
            if (v !in 0..255) throw IllegalArgumentException("Octet out of range in $s")
            acc = (acc shl 8) or v.toLong()
        }
        return acc
    }

    fun parseCustomTargets(spec: String, maxHosts: Int = 1024): List<String> {
        val out = LinkedHashSet<String>()
        val normalized = spec.trim().replace(Regex("\\s*-\\s*"), "-")
        val tokens = normalized.split(Regex("[,\\s;]+")).map { it.trim() }.filter { it.isNotEmpty() }
        for (tok in tokens) {
            when {
                "/" in tok -> {
                    val pair = tok.split("/", limit = 2)
                    val base = parseIpv4Strict(pair[0])
                    val prefix = pair[1].toIntOrNull() ?: throw IllegalArgumentException("Invalid CIDR: $tok")
                    if (prefix !in 16..32) throw IllegalArgumentException("Please use a prefix between /16 and /32: $tok")
                    val hostBits = 32 - prefix
                    val count = 1L shl hostBits
                    val mask = if (prefix == 0) 0L else ((0xFFFFFFFFL shl hostBits) and 0xFFFFFFFFL)
                    val network = base and mask
                    val start = if (count > 2L) network + 1L else network
                    val end = if (count > 2L) network + count - 2L else network + count - 1L
                    var cur = start
                    while (cur <= end && out.size < maxHosts) {
                        out.add(longToIp(cur))
                        cur++
                    }
                }
                "-" in tok -> {
                    val pair = tok.split("-", limit = 2)
                    if (pair[0].isBlank() || pair[1].isBlank()) throw IllegalArgumentException("Incomplete range: $tok")
                    var start = parseIpv4Strict(pair[0])
                    var end = if ("." in pair[1]) {
                        parseIpv4Strict(pair[1])
                    } else {
                        val oct = pair[1].toIntOrNull() ?: throw IllegalArgumentException("Invalid range end: $tok")
                        if (oct !in 0..255) throw IllegalArgumentException("End octet out of range: $tok")
                        val p = pair[0].trim().split(".")
                        parseIpv4Strict("${p[0]}.${p[1]}.${p[2]}.$oct")
                    }
                    if (end < start) {
                        val tmp = start; start = end; end = tmp
                    }
                    if (end - start > 65536L) throw IllegalArgumentException("Range exceeds 65,536 addresses.")
                    var cur = start
                    while (cur <= end && out.size < maxHosts) {
                        out.add(longToIp(cur))
                        cur++
                    }
                }
                else -> {
                    val ip = longToIp(parseIpv4Strict(tok))
                    out.add(ip)
                }
            }
            if (out.size >= maxHosts) break
        }
        return out.toList()
    }

    fun isValidIpv4(ip: String): Boolean {
        return try {
            val addr = InetAddress.getByName(ip)
            addr is Inet4Address && ip.count { it == '.' } == 3
        } catch (_: Exception) {
            false
        }
    }
}
