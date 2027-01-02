package com.maxengineering.maxipfinder

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.wifi.WifiManager
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.net.Inet4Address
import java.net.NetworkInterface

data class AdapterInfo(
    val id: String,
    val name: String,
    val description: String,
    val ip: String,
    val netmask: String,
    val cidr: String,
    val prefixLen: Int,
    val broadcast: String,
    val mac: String,
    val isWifi: Boolean,
    val isEthernet: Boolean,
    val isUp: Boolean,
    val hasIp: Boolean,
    val network: Network?,
)

object NetworkHelper {
    private val ETH_PREFIXES = listOf("eth", "usb", "enx", "rndis", "ncm", "lan", "en")
    private val IGNORE_PREFIXES = listOf(
        "rmnet", "ccmni", "tun", "tap", "dummy", "lo", "v4-", "ip6", "sit", "p2p", "aware", "clat", "ifb", "erspan", "gre"
    )

    private fun isIgnored(name: String): Boolean {
        val nl = name.lowercase()
        return nl == "lo" || IGNORE_PREFIXES.any { nl.startsWith(it) }
    }

    private fun isEthernetName(name: String): Boolean {
        val nl = name.lowercase()
        return ETH_PREFIXES.any { nl.startsWith(it) }
    }

    @Suppress("DEPRECATION")
    fun listAdapters(context: Context): List<AdapterInfo> {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        val netByIp = mutableMapOf<String, Pair<Network, NetworkCapabilities?>>()
        val netByIface = mutableMapOf<String, Pair<Network, NetworkCapabilities?>>()
        val cmEthEntries = mutableListOf<AdapterInfo>()

        if (cm != null) {
            for (net in cm.allNetworks) {
                val lp = try { cm.getLinkProperties(net) } catch (_: Exception) { null } ?: continue
                val caps = try { cm.getNetworkCapabilities(net) } catch (_: Exception) { null }
                val ifName = lp.interfaceName ?: ""
                if (ifName.isNotEmpty()) {
                    netByIface[ifName] = net to caps
                }
                for (la in lp.linkAddresses) {
                    val addr = la.address
                    if (addr is Inet4Address && !addr.isLoopbackAddress) {
                        val ip = addr.hostAddress ?: continue
                        netByIp[ip] = net to caps
                        val isEth = (caps?.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) == true) ||
                            isEthernetName(ifName)
                        val isWifi = (caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true) ||
                            ifName.lowercase().startsWith("wlan") || ifName.lowercase().startsWith("ap")
                        if (isEth && ifName.isNotEmpty()) {
                            val prefix = la.prefixLength.coerceIn(8, 30)
                            val maskLong = (0xFFFFFFFFL shl (32 - prefix)) and 0xFFFFFFFFL
                            val netLong = OuiDb.ipToLong(ip) and maskLong
                            val bcastLong = netLong or (maskLong.inv() and 0xFFFFFFFFL)
                            cmEthEntries.add(
                                AdapterInfo(
                                    id = ifName,
                                    name = ifName,
                                    description = "Ethernet / USB LAN ($ifName)",
                                    ip = ip,
                                    netmask = OuiDb.longToIp(maskLong),
                                    cidr = "${OuiDb.longToIp(netLong)}/$prefix",
                                    prefixLen = prefix,
                                    broadcast = OuiDb.longToIp(bcastLong),
                                    mac = "",
                                    isWifi = isWifi && !isEth,
                                    isEthernet = true,
                                    isUp = true,
                                    hasIp = true,
                                    network = net,
                                )
                            )
                        }
                    }
                }
            }
        }

        val list = mutableListOf<AdapterInfo>()
        val seenKeys = mutableSetOf<String>()

        try {
            val ifaces = NetworkInterface.getNetworkInterfaces()
            if (ifaces != null) {
                for (nif in ifaces) {
                    val name = nif.name ?: continue
                    if (nif.isLoopback || isIgnored(name)) continue
                    val macBytes = try { nif.hardwareAddress } catch (_: Exception) { null }
                    val mac = if (macBytes != null && macBytes.size == 6) {
                        macBytes.joinToString(":") { "%02X".format(it.toInt() and 0xFF) }
                    } else ""
                    val cleanMac = if (mac == "02:00:00:00:00:00" || mac == "00:00:00:00:00:00") "" else mac

                    val netFromIface = netByIface[name]
                    val capsIface = netFromIface?.second
                    val isEth = isEthernetName(name) ||
                        (capsIface?.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) == true)
                    val isWifi = !isEth && (
                        name.lowercase().startsWith("wlan") || name.lowercase().startsWith("ap") ||
                            (capsIface?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true)
                        )

                    var foundIpv4 = false
                    for (ia in nif.interfaceAddresses) {
                        val addr = ia.address
                        if (addr !is Inet4Address || addr.isLoopbackAddress) continue
                        val ip = addr.hostAddress ?: continue
                        foundIpv4 = true
                        val prefix = ia.networkPrefixLength.toInt().coerceIn(8, 30)
                        val maskLong = (0xFFFFFFFFL shl (32 - prefix)) and 0xFFFFFFFFL
                        val ipLong = OuiDb.ipToLong(ip)
                        val netLong = ipLong and maskLong
                        val bcastLong = netLong or (maskLong.inv() and 0xFFFFFFFFL)
                        val netPair = netByIp[ip] ?: netFromIface
                        val caps = netPair?.second
                        val finalEth = isEth || (caps?.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) == true)
                        val finalWifi = !finalEth && (isWifi || (caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true))

                        if (!finalEth && !finalWifi && netPair == null) continue
                        val key = "$name@$ip"
                        if (!seenKeys.add(key)) continue

                        val desc = when {
                            finalEth -> "Ethernet / USB LAN ($name)"
                            finalWifi -> "Wi-Fi ($name)"
                            else -> "Network ($name)"
                        }
                        list.add(
                            AdapterInfo(
                                id = key,
                                name = name,
                                description = desc,
                                ip = ip,
                                netmask = OuiDb.longToIp(maskLong),
                                cidr = "${OuiDb.longToIp(netLong)}/$prefix",
                                prefixLen = prefix,
                                broadcast = OuiDb.longToIp(bcastLong),
                                mac = cleanMac,
                                isWifi = finalWifi,
                                isEthernet = finalEth,
                                isUp = try { nif.isUp } catch (_: Exception) { true },
                                hasIp = true,
                                network = netPair?.first,
                            )
                        )
                    }

                    // Show plugged-in USB-C Ethernet even BEFORE it gets an IPv4 (e.g. direct PLC link!)
                    if (!foundIpv4 && isEth) {
                        val isUpNow = try { nif.isUp } catch (_: Exception) { false }
                        val key = "$name@noip"
                        if (seenKeys.add(key)) {
                            list.add(
                                AdapterInfo(
                                    id = key,
                                    name = name,
                                    description = "Ethernet / USB LAN ($name — No IP yet)",
                                    ip = "",
                                    netmask = "",
                                    cidr = "",
                                    prefixLen = 24,
                                    broadcast = "255.255.255.255",
                                    mac = cleanMac,
                                    isWifi = false,
                                    isEthernet = true,
                                    isUp = isUpNow,
                                    hasIp = false,
                                    network = netFromIface?.first,
                                )
                            )
                        }
                    }
                }
            }
        } catch (_: Exception) {
        }

        // Merge any ConnectivityManager Ethernet networks missed by NetworkInterface enumeration
        for (eth in cmEthEntries) {
            val key = "${eth.name}@${eth.ip}"
            if (seenKeys.add(key)) {
                list.add(eth.copy(id = key))
            }
        }

        // Always prioritize USB-C / OTG Ethernet WITH IPv4 first!
        list.sortWith(
            compareBy(
                { if (it.isEthernet && it.hasIp) 0 else if (it.hasIp && it.isWifi) 1 else if (it.isEthernet) 2 else 3 },
                { it.name }
            )
        )
        return list
    }

    fun acquireMulticastLock(context: Context): WifiManager.MulticastLock? {
        return try {
            val wm = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
            wm?.createMulticastLock("MaxIpFinderScan")?.apply {
                setReferenceCounted(false)
                acquire()
            }
        } catch (_: Exception) {
            null
        }
    }

    fun pingOnce(ip: String, ifaceName: String = "", timeoutSec: Int = 1): Double? {
        // Unrooted Android allows unprivileged ICMP echo via /system/bin/ping using ping_group_range
        val args = mutableListOf("/system/bin/ping", "-c", "1", "-W", timeoutSec.coerceAtLeast(1).toString())
        if (ifaceName.isNotEmpty()) {
            args.add("-I")
            args.add(ifaceName)
        }
        args.add(ip)
        val t0 = System.nanoTime()
        return try {
            val proc = ProcessBuilder(args).redirectErrorStream(true).start()
            val out = BufferedReader(InputStreamReader(proc.inputStream)).readText()
            val code = proc.waitFor()
            if (code == 0) {
                val m = Regex("""time[=<]\s*([\d.]+)\s*ms""", RegexOption.IGNORE_CASE).find(out)
                m?.groupValues?.get(1)?.toDoubleOrNull()
                    ?: (((System.nanoTime() - t0) / 100_000L) / 10.0)
            } else null
        } catch (_: Exception) {
            null
        }
    }

    fun readBestEffortArpTable(ifaceFilter: String = ""): Map<String, String> {
        val map = mutableMapOf<String, String>()
        // 1. Classic /proc/net/arp (works on Android 8-10 and rooted devices)
        try {
            val f = File("/proc/net/arp")
            if (f.canRead()) {
                f.forEachLine { line ->
                    val parts = line.trim().split(Regex("\\s+"))
                    if (parts.size >= 4 && OuiDb.isValidIpv4(parts[0])) {
                        if (ifaceFilter.isNotEmpty() && parts.size >= 6 && parts[5] != ifaceFilter) return@forEachLine
                        val mac = OuiDb.normalizeMac(parts[3])
                        if (mac.isNotEmpty() && mac != "00:00:00:00:00:00") {
                            map[parts[0]] = mac
                        }
                    }
                }
            }
        } catch (_: Exception) {
        }

        // 2. Fallback `ip neigh show` (works on some OEM builds when /proc/net/arp is hidden)
        if (map.isEmpty()) {
            try {
                val cmd = if (ifaceFilter.isNotEmpty()) listOf("ip", "neigh", "show", "dev", ifaceFilter)
                else listOf("ip", "neigh", "show")
                val proc = ProcessBuilder(cmd).redirectErrorStream(true).start()
                val text = BufferedReader(InputStreamReader(proc.inputStream)).readText()
                proc.waitFor()
                val macRe = Regex("""([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})""")
                for (line in text.lines()) {
                    if (line.contains("FAILED", ignoreCase = true) || line.contains("INCOMPLETE", ignoreCase = true)) continue
                    val parts = line.trim().split(Regex("\\s+"))
                    if (parts.isNotEmpty() && OuiDb.isValidIpv4(parts[0])) {
                        val m = macRe.find(line) ?: continue
                        val mac = OuiDb.normalizeMac(m.groupValues[1])
                        if (mac.isNotEmpty() && mac != "00:00:00:00:00:00") {
                            map[parts[0]] = mac
                        }
                    }
                }
            } catch (_: Exception) {
            }
        }
        return map
    }
}
