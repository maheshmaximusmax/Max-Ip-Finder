package com.maxengineering.maxipfinder

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.wifi.WifiManager
import java.io.File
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
    val network: Network?,
)

object NetworkHelper {
    @Suppress("DEPRECATION")
    fun listAdapters(context: Context): List<AdapterInfo> {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        val netByIp = mutableMapOf<String, Pair<Network, NetworkCapabilities?>>()
        if (cm != null) {
            for (net in cm.allNetworks) {
                val lp = cm.getLinkProperties(net) ?: continue
                val caps = cm.getNetworkCapabilities(net)
                for (la in lp.linkAddresses) {
                    val addr = la.address
                    if (addr is Inet4Address && !addr.isLoopbackAddress) {
                        addr.hostAddress?.let { netByIp[it] = net to caps }
                    }
                }
            }
        }

        val list = mutableListOf<AdapterInfo>()
        try {
            val ifaces = NetworkInterface.getNetworkInterfaces() ?: return emptyList()
            for (nif in ifaces) {
                if (nif.isLoopback || !nif.isUp) continue
                val name = nif.name ?: continue
                if (name.startsWith("rmnet") || name.startsWith("tun") || name.startsWith("dummy") || name.startsWith("ccmni")) {
                    continue
                }
                val macBytes = try { nif.hardwareAddress } catch (_: Exception) { null }
                val mac = if (macBytes != null && macBytes.size == 6) {
                    macBytes.joinToString(":") { "%02X".format(it.toInt() and 0xFF) }
                } else ""

                for (ia in nif.interfaceAddresses) {
                    val addr = ia.address
                    if (addr !is Inet4Address || addr.isLoopbackAddress) continue
                    val ip = addr.hostAddress ?: continue
                    val prefix = ia.networkPrefixLength.toInt().coerceIn(8, 30)
                    val maskLong = (0xFFFFFFFFL shl (32 - prefix)) and 0xFFFFFFFFL
                    val ipLong = OuiDb.ipToLong(ip)
                    val netLong = ipLong and maskLong
                    val bcastLong = netLong or (maskLong.inv() and 0xFFFFFFFFL)
                    val netPair = netByIp[ip]
                    val caps = netPair?.second
                    val isEth = name.startsWith("eth") || name.startsWith("usb") ||
                        (caps?.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) == true)
                    val isWifi = name.startsWith("wlan") || name.startsWith("ap") ||
                        (caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true)
                    if (!isEth && !isWifi && netPair == null) continue

                    val desc = when {
                        isEth -> "Ethernet / USB LAN ($name)"
                        isWifi -> "Wi-Fi ($name)"
                        else -> "Network ($name)"
                    }
                    list.add(
                        AdapterInfo(
                            id = name,
                            name = name,
                            description = desc,
                            ip = ip,
                            netmask = OuiDb.longToIp(maskLong),
                            cidr = "${OuiDb.longToIp(netLong)}/$prefix",
                            prefixLen = prefix,
                            broadcast = OuiDb.longToIp(bcastLong),
                            mac = if (mac == "02:00:00:00:00:00" || mac == "00:00:00:00:00:00") "" else mac,
                            isWifi = isWifi,
                            isEthernet = isEth,
                            isUp = true,
                            network = netPair?.first,
                        )
                    )
                }
            }
        } catch (_: Exception) {
        }

        // Prioritize wired USB-C / OTG Ethernet ahead of Wi-Fi
        list.sortWith(compareBy({ if (it.isEthernet) 0 else 1 }, { if (it.isWifi) 0 else 1 }, { it.name }))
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

    fun readBestEffortArpTable(): Map<String, String> {
        // Android 11+ restricts /proc/net/arp for regular apps; returns empty gracefully when blocked
        val map = mutableMapOf<String, String>()
        try {
            val f = File("/proc/net/arp")
            if (!f.canRead()) return map
            f.forEachLine { line ->
                val parts = line.trim().split(Regex("\\s+"))
                if (parts.size >= 4 && OuiDb.isValidIpv4(parts[0])) {
                    val mac = OuiDb.normalizeMac(parts[3])
                    if (mac.isNotEmpty() && mac != "00:00:00:00:00:00") {
                        map[parts[0]] = mac
                    }
                }
            }
        } catch (_: Exception) {
        }
        return map
    }
}
