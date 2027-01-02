package com.maxengineering.maxipfinder

import android.content.Context
import android.os.Build
import org.json.JSONArray
import org.json.JSONObject
import java.net.ConnectException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.Socket
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

private data class DeviceRecord(
    var key: String,
    var ip: String,
    var mac: String = "",
    var vendor: String = "Unknown Vendor",
    var isIndustrialOui: Boolean = false,
    var stationName: String = "",
    var productName: String = "",
    var deviceType: String = "",
    var serial: String = "",
    var revision: String = "",
    var amsNetId: String = "",
    val sources: LinkedHashSet<String> = LinkedHashSet(),
    var openPorts: MutableList<Int> = mutableListOf(),
    var pingMs: Double? = null,
    var verifiedAt: String = "",
    var firstSeen: String = "",
    var lastSeen: String = "",
    var note: String = "",
    var subnetStatus: String = "ready",
)

class ScannerEngine(private val context: Context) {
    private val prefs = context.getSharedPreferences("max_ip_finder_notes", Context.MODE_PRIVATE)
    private val lock = Any()
    private val verifyLock = Any()

    private val devices = LinkedHashMap<String, DeviceRecord>()
    private val stopFlag = AtomicBoolean(false)
    private val txCount = AtomicInteger(0)
    private val rxCount = AtomicInteger(0)

    @Volatile private var running = false
    @Volatile private var verifyingAll = false
    @Volatile private var verifyingKey = ""
    @Volatile private var phase = "Ready — connect to Wi-Fi or USB-C Ethernet and tap Quick Find."
    @Volatile private var progress = 0.0
    @Volatile private var currentTarget = ""
    @Volatile private var errorMsg = ""
    @Volatile private var noticeMsg = ""
    @Volatile private var selectedAdapterId = ""
    @Volatile private var startedAtMs = 0L
    @Volatile private var finishedAtMs = 0L

    private fun nowTime(): String = SimpleDateFormat("HH:mm:ss", Locale.US).format(Date())

    private fun loadNote(key: String): String = prefs.getString(key, "") ?: ""

    fun setNote(key: String, note: String) {
        val clean = note.trim().take(300)
        synchronized(lock) {
            if (clean.isEmpty()) prefs.edit().remove(key).apply()
            else prefs.edit().putString(key, clean).apply()
            devices[key]?.note = clean
        }
    }

    fun clearDevices() {
        synchronized(lock) { devices.clear() }
    }

    fun stop() {
        stopFlag.set(true)
        if (running) phase = "Stopping..."
        else if (verifyingAll) phase = "Stopping verification..."
    }

    fun getAppInfoJson(): String = JSONObject().apply {
        put("name", "Max Ip Finder")
        put("version", "1.3.0")
        put("platform", "android")
        put("sdk_int", Build.VERSION.SDK_INT)
        put("model", "${Build.MANUFACTURER} ${Build.MODEL}")
        put("mac_restricted", Build.VERSION.SDK_INT >= 30)
    }.toString()

    fun getAdaptersJson(): String {
        val list = NetworkHelper.listAdapters(context)
        val arr = JSONArray()
        for (a in list) {
            arr.put(JSONObject().apply {
                put("id", a.id)
                put("name", a.name)
                put("description", a.description)
                put("ip", a.ip)
                put("netmask", a.netmask)
                put("cidr", a.cidr)
                put("prefixlen", a.prefixLen)
                put("broadcast", a.broadcast)
                put("mac", a.mac)
                put("is_wifi", a.isWifi)
                put("is_ethernet", a.isEthernet)
                put("is_up", a.isUp)
            })
        }
        return JSONObject().apply {
            put("adapters", arr)
            put("mac_restricted", Build.VERSION.SDK_INT >= 30)
        }.toString()
    }

    private fun pickAdapter(adapterId: String): AdapterInfo? {
        val list = NetworkHelper.listAdapters(context)
        return list.firstOrNull { it.id == adapterId } ?: list.firstOrNull()
    }

    private fun subnetStatus(deviceIp: String, adapter: AdapterInfo?): String {
        if (deviceIp.isBlank()) return "no_ip"
        if (adapter == null || adapter.ip.isBlank()) return "no_pc_ip"
        val mask = (0xFFFFFFFFL shl (32 - adapter.prefixLen)) and 0xFFFFFFFFL
        val aNet = OuiDb.ipToLong(adapter.ip) and mask
        val dNet = OuiDb.ipToLong(deviceIp) and mask
        return if (aNet == dNet) "ready" else "different_subnet"
    }

    private fun upsertDevice(
        ip: String,
        mac: String,
        source: String,
        meta: ProtocolMeta? = null,
        pingMs: Double? = null,
        adapter: AdapterInfo? = null,
    ) {
        val normMac = OuiDb.normalizeMac(mac)
        val now = nowTime()
        synchronized(lock) {
            var rec: DeviceRecord? = null
            var targetKey = if (normMac.isNotEmpty()) normMac else "IP:$ip"

            if (normMac.isNotEmpty()) {
                rec = devices[normMac]
                val orphan = if (ip.isNotEmpty()) devices.remove("IP:$ip") else null
                if (rec == null && orphan != null) {
                    rec = orphan
                    rec.key = normMac
                    rec.mac = normMac
                    if (rec.note.isEmpty()) rec.note = loadNote(normMac)
                    devices[normMac] = rec
                } else if (rec != null && orphan != null) {
                    rec.sources.addAll(orphan.sources)
                    if (rec.stationName.isEmpty()) rec.stationName = orphan.stationName
                    if (rec.productName.isEmpty()) rec.productName = orphan.productName
                    if (rec.deviceType.isEmpty()) rec.deviceType = orphan.deviceType
                    if (rec.serial.isEmpty()) rec.serial = orphan.serial
                    if (rec.revision.isEmpty()) rec.revision = orphan.revision
                    if (rec.amsNetId.isEmpty()) rec.amsNetId = orphan.amsNetId
                    if (rec.note.isEmpty()) rec.note = orphan.note
                    if (rec.pingMs == null) rec.pingMs = orphan.pingMs
                    if (orphan.openPorts.isNotEmpty()) {
                        rec.openPorts = (rec.openPorts + orphan.openPorts).distinct().sorted().toMutableList()
                    }
                }
            } else if (ip.isNotEmpty()) {
                rec = devices.values.firstOrNull { it.ip == ip }
                if (rec != null) targetKey = rec.key
                else rec = devices[targetKey]
            }

            val macLookup = OuiDb.lookupMacVendor(normMac)
            if (rec == null) {
                rec = DeviceRecord(
                    key = targetKey,
                    ip = ip,
                    mac = normMac,
                    vendor = macLookup.first,
                    isIndustrialOui = macLookup.third,
                    firstSeen = now,
                    lastSeen = now,
                    note = loadNote(targetKey),
                )
                devices[targetKey] = rec
            } else {
                rec.lastSeen = now
                if (ip.isNotEmpty() && rec.ip.isEmpty()) rec.ip = ip
                if (!rec.isIndustrialOui && macLookup.third) {
                    rec.vendor = macLookup.first
                    rec.isIndustrialOui = true
                }
            }

            if (source.isNotEmpty()) rec.sources.add(source)
            if (pingMs != null && rec.pingMs == null) rec.pingMs = pingMs
            if (meta != null) {
                if (meta.stationName.isNotEmpty()) rec.stationName = meta.stationName
                if (meta.productName.isNotEmpty()) {
                    rec.productName = meta.productName
                    if (rec.stationName.isEmpty()) rec.stationName = meta.productName
                }
                if (meta.deviceType.isNotEmpty()) rec.deviceType = meta.deviceType
                if (meta.serial.isNotEmpty()) rec.serial = meta.serial
                if (meta.revision.isNotEmpty()) rec.revision = meta.revision
                if (meta.amsNetId.isNotEmpty()) rec.amsNetId = meta.amsNetId
                if (meta.vendor.isNotEmpty()) {
                    rec.vendor = meta.vendor
                    rec.isIndustrialOui = true
                }
                if (meta.source.isNotEmpty()) rec.sources.add(meta.source)
            }
            rec.subnetStatus = subnetStatus(rec.ip, adapter)
        }
    }

    fun startScan(adapterId: String, mode: String, customRange: String): String {
        synchronized(lock) {
            if (running) return errJson("A scan is already running.")
            if (verifyingAll) return errJson("Port verification is running.")
        }
        val adapter = pickAdapter(adapterId)
            ?: return errJson("No active Wi-Fi or Ethernet interface found. Connect to a network first.")

        if (adapter.ip.isBlank()) {
            return errJson(
                "Ethernet adapter '${adapter.name}' has no IPv4 address yet. " +
                    "Connect to a DHCP router OR set a static IP in Android Settings → Network → Ethernet (e.g. 192.168.1.100 / 255.255.255.0)."
            )
        }

        val customIps = if (mode == "custom") {
            try {
                val parsed = OuiDb.parseCustomTargets(customRange, 1024)
                if (parsed.isEmpty()) return errJson("Enter a valid CIDR or IP range (e.g. 192.168.1.0/24).")
                parsed
            } catch (e: Exception) {
                return errJson(e.message ?: "Invalid target range.")
            }
        } else emptyList()

        stopFlag.set(false)
        txCount.set(0)
        rxCount.set(0)
        running = true
        errorMsg = ""
        noticeMsg = ""
        phase = "Starting..."
        progress = 2.0
        currentTarget = ""
        selectedAdapterId = adapter.id
        startedAtMs = System.currentTimeMillis()
        finishedAtMs = 0L

        Thread {
            val mLock = NetworkHelper.acquireMulticastLock(context)
            try {
                runScanWorker(adapter, mode, customIps)
            } catch (e: Exception) {
                errorMsg = e.message ?: e.javaClass.simpleName
                phase = "Error"
            } finally {
                try { mLock?.release() } catch (_: Exception) {}
                running = false
                finishedAtMs = System.currentTimeMillis()
                if (errorMsg.isEmpty()) {
                    phase = if (stopFlag.get()) "Stopped" else "Complete"
                    if (!stopFlag.get()) progress = 100.0
                }
                currentTarget = ""
            }
        }.start()

        return JSONObject().apply {
            put("ok", true)
            put("adapter", adapter.description)
            put("mode", mode)
        }.toString()
    }

    private fun runUdpDiscoveryRound(adapter: AdapterInfo, listenMs: Long) {
        val payloads = mutableListOf<Triple<Int, ByteArray, String>>()
        payloads.add(Triple(44818, Protocols.buildEnipListIdentity(), "enip"))
        payloads.add(Triple(48899, Protocols.buildBeckhoffAdsDiscovery(adapter.ip), "ads"))
        for (dp in intArrayOf(45237, 5006, 5560)) {
            for (spl in Protocols.buildSlmpNodeSearchPayloads()) {
                payloads.add(Triple(dp, spl, "slmp"))
            }
        }

        val bcasts = listOf("255.255.255.255", adapter.broadcast).distinct()
        val openSockets = mutableListOf<Triple<DatagramSocket, String, Int>>()
        try {
            for ((dport, pl, kind) in payloads) {
                if (stopFlag.get()) break
                try {
                    val sock = DatagramSocket(null)
                    sock.reuseAddress = true
                    sock.broadcast = true
                    sock.soTimeout = 50
                    adapter.network?.let { try { it.bindSocket(sock) } catch (_: Exception) {} }
                    try {
                        sock.bind(InetSocketAddress(InetAddress.getByName(adapter.ip), 0))
                    } catch (_: Exception) {
                        sock.bind(InetSocketAddress(0))
                    }
                    for (b in bcasts) {
                        try {
                            sock.send(DatagramPacket(pl, pl.size, InetAddress.getByName(b), dport))
                            txCount.incrementAndGet()
                        } catch (_: Exception) {}
                    }
                    openSockets.add(Triple(sock, kind, dport))
                } catch (_: Exception) {}
            }

            val buf = ByteArray(4096)
            val endAt = System.currentTimeMillis() + listenMs
            while (System.currentTimeMillis() < endAt && !stopFlag.get() && openSockets.isNotEmpty()) {
                for ((sock, kind, dport) in openSockets) {
                    try {
                        val pkt = DatagramPacket(buf, buf.size)
                        sock.receive(pkt)
                        val rip = pkt.address?.hostAddress ?: continue
                        if (rip == adapter.ip) continue
                        rxCount.incrementAndGet()
                        val meta = when (kind) {
                            "enip" -> Protocols.parseEnipListIdentity(pkt.data, pkt.length)
                            "ads" -> Protocols.parseBeckhoffAds(pkt.data, pkt.length)
                            else -> Protocols.parseSlmpResponse(pkt.data, pkt.length)
                        }
                        if (meta != null) {
                            upsertDevice(meta.ip.ifEmpty { rip }, "", meta.source, meta, null, adapter)
                        } else {
                            upsertDevice(rip, "", "UDP/$dport", null, null, adapter)
                        }
                    } catch (_: Exception) {}
                }
            }
        } finally {
            openSockets.forEach { try { it.first.close() } catch (_: Exception) {} }
        }
    }

    private fun closeRst(s: Socket) {
        try { s.setSoLinger(true, 0) } catch (_: Exception) {}
        try { s.close() } catch (_: Exception) {}
    }

    private fun runScanWorker(adapter: AdapterInfo, mode: String, customIps: List<String>) {
        if (mode == "watch") {
            phase = "Watching for devices (EtherNet/IP, SLMP, ADS)..."
            progress = 100.0
            noticeMsg = "Android blocks raw Layer 2 (PROFINET DCP / passive ARP) without root; monitoring UDP industrial broadcasts."
            while (!stopFlag.get()) {
                runUdpDiscoveryRound(adapter, 1100L)
                for (i in 0 until 16) {
                    if (stopFlag.get()) break
                    Thread.sleep(250)
                }
            }
            return
        }

        if (adapter.isEthernet) {
            noticeMsg = "USB-C Ethernet (${adapter.name} · ${adapter.ip}/${adapter.prefixLen}): scanning directly on wired link." +
                (if (adapter.network == null) " Tip: turn Wi-Fi OFF if your PLC link has no internet." else "")
        } else if (Build.VERSION.SDK_INT >= 30) {
            noticeMsg = "Same-subnet mode on ${adapter.name} (${adapter.ip}/${adapter.prefixLen})."
        }

        phase = "Sending EtherNet/IP, SLMP & ADS discovery..."
        progress = 10.0
        runUdpDiscoveryRound(adapter, 750L)
        if (stopFlag.get()) return

        val targets: List<String> = if (mode == "custom") {
            customIps
        } else {
            val prefix = if (adapter.prefixLen < 22) 24 else adapter.prefixLen
            val mask = (0xFFFFFFFFL shl (32 - prefix)) and 0xFFFFFFFFL
            val net = OuiDb.ipToLong(adapter.ip) and mask
            val count = 1L shl (32 - prefix)
            val list = mutableListOf<String>()
            var cur = net + 1L
            while (cur < net + count - 1L) {
                val ip = OuiDb.longToIp(cur)
                if (ip != adapter.ip) list.add(ip)
                cur++
            }
            list
        }

        val total = maxOf(1, targets.size)
        currentTarget = if (targets.isNotEmpty()) "${targets.first().substringBeforeLast('.')}.0/24" else ""
        phase = "Fast scanning ${if (adapter.isEthernet) "Ethernet" else "subnet"} (0/$total)..."
        progress = 16.0

        val nif = try { NetworkInterface.getByName(adapter.name) } catch (_: Exception) { null }
        val fastPorts = intArrayOf(80, 443, 502, 102, 44818, 5562, 5007, 4840, 22, 8080, 445)
        val pool = Executors.newFixedThreadPool(64)
        val done = AtomicInteger(0)
        try {
            val futures = targets.map { ip ->
                pool.submit {
                    if (stopFlag.get()) return@submit
                    txCount.incrementAndGet()
                    var found = false
                    var rtt: Double? = null
                    var hitPort = 0
                    var via = ""

                    // 1. Fast TCP probe bound explicitly to USB-C Ethernet / Wi-Fi interface:
                    //    - connect() success -> LIVE with open port
                    //    - ECONNREFUSED (TCP RST reply!) -> 100% LIVE host even with ports closed!
                    for (port in fastPorts) {
                        if (stopFlag.get()) break
                        val s = Socket()
                        try {
                            adapter.network?.let { try { it.bindSocket(s) } catch (_: Exception) {} }
                            if (adapter.network == null && adapter.ip.isNotEmpty()) {
                                try { s.bind(InetSocketAddress(InetAddress.getByName(adapter.ip), 0)) } catch (_: Exception) {}
                            }
                            val tp = System.nanoTime()
                            s.connect(InetSocketAddress(ip, port), 130)
                            rtt = ((System.nanoTime() - tp) / 100_000L) / 10.0
                            found = true
                            hitPort = port
                            via = "TCP/$port"
                            break
                        } catch (ce: ConnectException) {
                            val msg = (ce.message ?: "").lowercase()
                            if (msg.contains("refused") || msg.contains("econnrefused")) {
                                found = true
                                via = "TCP RST"
                                break
                            }
                        } catch (_: Exception) {
                        } finally {
                            closeRst(s)
                        }
                    }

                    // 2. If TCP didn't confirm (e.g. stealth firewall), run interface-bound ICMP ping / isReachable
                    if (!found && !stopFlag.get()) {
                        val pingRtt = NetworkHelper.pingOnce(ip, adapter.name, 1)
                        if (pingRtt != null) {
                            found = true
                            rtt = pingRtt
                            via = "ICMP Ping"
                        } else {
                            val t0 = System.nanoTime()
                            try {
                                if (InetAddress.getByName(ip).isReachable(nif, 0, 180)) {
                                    rtt = ((System.nanoTime() - t0) / 100_000L) / 10.0
                                    found = true
                                    via = "ICMP Reachable"
                                }
                            } catch (_: Exception) {}
                        }
                    }

                    if (found) {
                        rxCount.incrementAndGet()
                        upsertDevice(ip, "", via.ifEmpty { "LAN Reply" }, null, rtt, adapter)
                        if (hitPort > 0) {
                            synchronized(lock) {
                                devices.values.firstOrNull { it.ip == ip }?.let { rec ->
                                    if (!rec.openPorts.contains(hitPort)) {
                                        rec.openPorts.add(hitPort)
                                        rec.openPorts.sort()
                                    }
                                }
                            }
                        }
                    }

                    val c = done.incrementAndGet()
                    if (c % 6 == 0 || c == total) {
                        phase = "Scanning ${if (adapter.isEthernet) "Ethernet" else "subnet"} ($c/$total)"
                        progress = 16.0 + (80.0 * c / total)
                    }
                }
            }
            for (f in futures) {
                if (stopFlag.get()) break
                try { f.get() } catch (_: Exception) {}
            }
        } finally {
            pool.shutdownNow()
        }

        // Best-effort MAC merge (works on Android 8-10, some OEM builds, and rooted phones)
        val arpMap = NetworkHelper.readBestEffortArpTable(adapter.name)
        if (arpMap.isNotEmpty()) {
            for ((ip, mac) in arpMap) {
                if (ip != adapter.ip) {
                    upsertDevice(ip, mac, "ARP Cache", null, null, adapter)
                }
            }
        }
    }

    fun verifyDevice(key: String, adapterId: String): String {
        synchronized(verifyLock) {
            val targetIp: String
            synchronized(lock) {
                val dev = devices[key] ?: return errJson("Device not found.")
                if (dev.ip.isBlank()) return errJson("Device has no IPv4 address.")
                targetIp = dev.ip
                verifyingKey = key
            }

            try {
                val adapter = pickAdapter(adapterId.ifEmpty { selectedAdapterId })
                val openPorts = mutableListOf<Int>()
                var rtt: Double? = null

                // Ping RTT check
                try {
                    val t0 = System.nanoTime()
                    if (InetAddress.getByName(targetIp).isReachable(450)) {
                        rtt = ((System.nanoTime() - t0) / 100_000L) / 10.0
                    }
                } catch (_: Exception) {}

                // Unicast EtherNet/IP + Beckhoff ADS + SLMP probes
                var foundMeta: ProtocolMeta? = null
                if (adapter != null) {
                    try {
                        val sock = DatagramSocket()
                        sock.soTimeout = 180
                        adapter.network?.let { try { it.bindSocket(sock) } catch (_: Exception) {} }
                        val dst = InetAddress.getByName(targetIp)
                        val enip = Protocols.buildEnipListIdentity()
                        sock.send(DatagramPacket(enip, enip.size, dst, 44818))
                        val ads = Protocols.buildBeckhoffAdsDiscovery(adapter.ip)
                        sock.send(DatagramPacket(ads, ads.size, dst, 48899))
                        for (spl in Protocols.buildSlmpNodeSearchPayloads()) {
                            sock.send(DatagramPacket(spl, spl.size, dst, 45237))
                        }
                        val buf = ByteArray(4096)
                        val end = System.currentTimeMillis() + 380L
                        while (System.currentTimeMillis() < end) {
                            try {
                                val pkt = DatagramPacket(buf, buf.size)
                                sock.receive(pkt)
                                val parsed = Protocols.parseEnipListIdentity(pkt.data, pkt.length)
                                    ?: Protocols.parseBeckhoffAds(pkt.data, pkt.length)
                                    ?: Protocols.parseSlmpResponse(pkt.data, pkt.length)
                                if (parsed != null) foundMeta = parsed
                            } catch (_: Exception) { break }
                        }
                        sock.close()
                    } catch (_: Exception) {}
                }

                // Probe all 29 TCP ports safely with immediate RST close
                val pool = Executors.newFixedThreadPool(16)
                try {
                    val futures = OuiDb.INDUSTRIAL_TCP_PORTS.map { pd ->
                        pool.submit<Int?> {
                            val s = Socket()
                            try {
                                adapter?.network?.let { try { it.bindSocket(s) } catch (_: Exception) {} }
                                val tp = System.nanoTime()
                                s.connect(InetSocketAddress(targetIp, pd.port), 300)
                                if (rtt == null) rtt = ((System.nanoTime() - tp) / 100_000L) / 10.0
                                pd.port
                            } catch (_: Exception) {
                                null
                            } finally {
                                closeRst(s)
                            }
                        }
                    }
                    for (f in futures) {
                        val p = try { f.get() } catch (_: Exception) { null }
                        if (p != null) openPorts.add(p)
                    }
                } finally {
                    pool.shutdownNow()
                }
                openPorts.sort()

                val devJson: JSONObject
                synchronized(lock) {
                    val rec = devices[key] ?: return errJson("Device removed.")
                    rec.openPorts = openPorts
                    if (rtt != null) rec.pingMs = rtt
                    rec.verifiedAt = nowTime()
                    foundMeta?.let { m ->
                        if (m.stationName.isNotEmpty()) rec.stationName = m.stationName
                        if (m.productName.isNotEmpty()) {
                            rec.productName = m.productName
                            if (rec.stationName.isEmpty()) rec.stationName = m.productName
                        }
                        if (m.deviceType.isNotEmpty()) rec.deviceType = m.deviceType
                        if (m.serial.isNotEmpty()) rec.serial = m.serial
                        if (m.revision.isNotEmpty()) rec.revision = m.revision
                        if (m.amsNetId.isNotEmpty()) rec.amsNetId = m.amsNetId
                        if (m.vendor.isNotEmpty()) { rec.vendor = m.vendor; rec.isIndustrialOui = true }
                        rec.sources.add(m.source)
                    }
                    rec.subnetStatus = subnetStatus(rec.ip, adapter)
                    devJson = deviceToJson(rec)
                }
                return JSONObject().apply {
                    put("ok", true)
                    put("device", devJson)
                }.toString()
            } catch (e: Exception) {
                return errJson(e.message ?: "Verification failed.")
            } finally {
                verifyingKey = ""
            }
        }
    }

    fun startVerifyOne(key: String, adapterId: String): String {
        synchronized(lock) {
            if (running) return errJson("Wait for the current scan to finish.")
            if (verifyingKey.isNotEmpty() || verifyingAll) return errJson("Verification is already running.")
            if (!devices.containsKey(key)) return errJson("Device not found.")
            verifyingKey = key
        }
        Thread { verifyDevice(key, adapterId) }.start()
        return JSONObject().apply { put("ok", true) }.toString()
    }

    fun startVerifyAll(adapterId: String): String {
        val keys: List<String>
        synchronized(lock) {
            if (running) return errJson("Wait for the current scan to finish.")
            if (verifyingAll) return errJson("Verification is already running.")
            keys = devices.values.filter { it.ip.isNotEmpty() }.map { it.key }
            if (keys.isEmpty()) return errJson("No devices to verify.")
            verifyingAll = true
            progress = 2.0
            phase = "Verifying ports (0/${keys.size})..."
            startedAtMs = System.currentTimeMillis()
            finishedAtMs = 0L
        }
        stopFlag.set(false)
        Thread {
            try {
                keys.forEachIndexed { idx, k ->
                    if (stopFlag.get()) return@forEachIndexed
                    verifyDevice(k, adapterId)
                    val done = idx + 1
                    progress = 100.0 * done / keys.size
                    phase = "Verifying ports ($done/${keys.size})"
                }
            } finally {
                val stopped = stopFlag.get()
                verifyingAll = false
                finishedAtMs = System.currentTimeMillis()
                phase = if (stopped) "Verification stopped" else "Verified ${keys.size} device(s)"
                if (!stopped) progress = 100.0
            }
        }.start()
        return JSONObject().apply { put("ok", true); put("total", keys.size) }.toString()
    }

    private fun deviceToJson(d: DeviceRecord): JSONObject {
        val labels = JSONArray()
        for (p in d.openPorts) {
            val (lbl, cat) = OuiDb.portLabel(p)
            labels.put(JSONObject().apply {
                put("port", p)
                put("label", lbl)
                put("category", cat)
            })
        }
        return JSONObject().apply {
            put("key", d.key)
            put("ip", d.ip)
            put("mac", d.mac)
            put("vendor", d.vendor)
            put("is_industrial_oui", d.isIndustrialOui)
            put("station_name", d.stationName)
            put("product_name", d.productName)
            put("device_type", d.deviceType)
            put("serial", d.serial)
            put("revision", d.revision)
            put("ams_net_id", d.amsNetId)
            put("sources", JSONArray(d.sources.toList()))
            put("open_ports", JSONArray(d.openPorts))
            put("port_labels", labels)
            if (d.pingMs != null) put("ping_ms", d.pingMs) else put("ping_ms", JSONObject.NULL)
            put("verified_at", d.verifiedAt)
            put("first_seen", d.firstSeen)
            put("last_seen", d.lastSeen)
            put("note", d.note)
            put("subnet_status", d.subnetStatus)
        }
    }

    fun getStateJson(): String {
        val list: List<DeviceRecord>
        synchronized(lock) {
            list = devices.values.sortedWith(compareBy({ OuiDb.ipToLong(it.ip) }, { it.mac }))
        }
        val arr = JSONArray()
        for (d in list) arr.put(deviceToJson(d))
        val elapsed = if (startedAtMs > 0L) {
            val end = if (finishedAtMs > 0L) finishedAtMs else System.currentTimeMillis()
            ((end - startedAtMs) / 100L) / 10.0
        } else 0.0
        return JSONObject().apply {
            put("running", running)
            put("verifying_all", verifyingAll)
            put("verifying_key", verifyingKey)
            put("phase", phase)
            put("progress", progress)
            put("current_target", currentTarget)
            put("packets_sent", txCount.get())
            put("packets_recv", rxCount.get())
            put("elapsed_sec", elapsed)
            put("error", errorMsg)
            put("notice", noticeMsg)
            put("devices", arr)
        }.toString()
    }

    fun exportCsv(): String {
        val sb = StringBuilder("\uFEFF")
        sb.appendLine("IP Address,MAC Address,Vendor,Station / Product Name,Device Type,AMS Net ID,Serial,Revision,Ping (ms),Open Ports,Discovery Sources,First Seen,Last Seen,Note")
        val list = synchronized(lock) { devices.values.sortedWith(compareBy({ OuiDb.ipToLong(it.ip) }, { it.mac })) }
        for (d in list) {
            val ports = d.openPorts.joinToString("; ") { "$it (${OuiDb.portLabel(it).first})" }
            val cols = listOf(
                d.ip, d.mac, d.vendor, d.stationName.ifEmpty { d.productName },
                d.deviceType, d.amsNetId, d.serial, d.revision,
                d.pingMs?.toString() ?: "", ports, d.sources.joinToString("; "),
                d.firstSeen, d.lastSeen, d.note,
            )
            sb.appendLine(cols.joinToString(",") { "\"${it.replace("\"", "\"\"")}\"" })
        }
        return sb.toString()
    }

    fun exportJson(): String {
        val state = JSONObject(getStateJson())
        return JSONObject().apply {
            put("application", "Max Ip Finder (Android)")
            put("version", "1.3.0")
            put("exported_at", SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss", Locale.US).format(Date()))
            put("devices", state.getJSONArray("devices"))
        }.toString(2)
    }

    private fun errJson(msg: String): String = JSONObject().apply {
        put("ok", false)
        put("error", msg)
    }.toString()
}
