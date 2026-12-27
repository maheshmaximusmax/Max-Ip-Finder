package com.maxengineering.maxipfinder

import java.nio.ByteBuffer
import java.nio.ByteOrder

data class ProtocolMeta(
    val source: String,
    val ip: String = "",
    val vendor: String = "",
    val category: String = "",
    val stationName: String = "",
    val productName: String = "",
    val deviceType: String = "",
    val serial: String = "",
    val revision: String = "",
    val amsNetId: String = "",
)

object Protocols {
    private fun hexToBytes(hex: String): ByteArray {
        val len = hex.length
        val out = ByteArray(len / 2)
        var i = 0
        while (i < len) {
            out[i / 2] = ((Character.digit(hex[i], 16) shl 4) + Character.digit(hex[i + 1], 16)).toByte()
            i += 2
        }
        return out
    }

    private fun cleanAscii(data: ByteArray, offset: Int, length: Int): String {
        if (offset >= data.size || length <= 0) return ""
        val end = minOf(data.size, offset + length)
        val sb = StringBuilder()
        for (i in offset until end) {
            val c = data[i].toInt() and 0xFF
            if (c in 32..126) sb.append(c.toChar())
        }
        return sb.toString().trim()
    }

    private fun ipFromBytes(data: ByteArray, offset: Int): String {
        if (offset + 4 > data.size) return ""
        return "${data[offset].toInt() and 0xFF}.${data[offset + 1].toInt() and 0xFF}." +
            "${data[offset + 2].toInt() and 0xFF}.${data[offset + 3].toInt() and 0xFF}"
    }

    fun buildEnipListIdentity(): ByteArray {
        val buf = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN)
        buf.putShort(0x0063)
        buf.putShort(0)
        buf.putInt(0)
        buf.putInt(0)
        buf.put("MAXIPFND".toByteArray(Charsets.US_ASCII))
        buf.putInt(0)
        return buf.array()
    }

    fun buildSlmpNodeSearchPayloads(): List<ByteArray> = listOf(
        hexToBytes("500000ffff030006000a00300e0000"),
        hexToBytes("500000ffff03000c000a00300e0000000000000000"),
    )

    fun buildBeckhoffAdsDiscovery(srcIp: String): ByteArray {
        val buf = ByteBuffer.allocate(28).order(ByteOrder.LITTLE_ENDIAN)
        buf.put(hexToBytes("03661471"))
        buf.putInt(0) // reserved
        buf.putInt(1) // request id
        buf.putInt(0) // flags
        val octets = srcIp.split(".").map { (it.toIntOrNull() ?: 0) and 0xFF }
        if (octets.size == 4) {
            octets.forEach { buf.put(it.toByte()) }
        } else {
            buf.put(ByteArray(4))
        }
        buf.put(1); buf.put(1)
        buf.putShort(0x2710)
        buf.putInt(0)
        return buf.array()
    }

    fun parseEnipListIdentity(data: ByteArray, length: Int): ProtocolMeta? {
        if (length < 26 || data.size < length) return null
        val buf = ByteBuffer.wrap(data, 0, length).order(ByteOrder.LITTLE_ENDIAN)
        val cmd = buf.short.toInt() and 0xFFFF
        val encapLen = buf.short.toInt() and 0xFFFF
        buf.int // session
        val status = buf.int
        if (cmd != 0x0063 || status != 0 || encapLen < 2) return null
        val end = minOf(length, 24 + encapLen)
        if (end < 26) return null
        val itemCount = ByteBuffer.wrap(data, 24, 2).order(ByteOrder.LITTLE_ENDIAN).short.toInt() and 0xFFFF
        var offset = 26
        for (i in 0 until minOf(itemCount, 16)) {
            if (offset + 4 > end) break
            val hdr = ByteBuffer.wrap(data, offset, 4).order(ByteOrder.LITTLE_ENDIAN)
            val itemType = hdr.short.toInt() and 0xFFFF
            val itemLen = hdr.short.toInt() and 0xFFFF
            offset += 4
            if (offset + itemLen > end) break
            if (itemType == 0x000C && itemLen >= 33) {
                val ip = ipFromBytes(data, offset + 6)
                val metaBuf = ByteBuffer.wrap(data, offset + 18, 14).order(ByteOrder.LITTLE_ENDIAN)
                val vid = metaBuf.short.toInt() and 0xFFFF
                val devType = metaBuf.short.toInt() and 0xFFFF
                metaBuf.short // product code
                val revMaj = data[offset + 24].toInt() and 0xFF
                val revMin = data[offset + 25].toInt() and 0xFF
                val serial = ByteBuffer.wrap(data, offset + 28, 4).order(ByteOrder.LITTLE_ENDIAN).int.toLong() and 0xFFFFFFFFL
                val nameLen = data[offset + 32].toInt() and 0xFF
                val pname = cleanAscii(data, offset + 33, minOf(itemLen - 33, nameLen))
                val vendor = OuiDb.CIP_VENDOR_IDS[vid] ?: ""
                return ProtocolMeta(
                    source = "EtherNet/IP",
                    ip = if (ip != "0.0.0.0") ip else "",
                    vendor = vendor,
                    stationName = pname,
                    productName = pname,
                    deviceType = OuiDb.CIP_DEVICE_TYPES[devType] ?: "CIP Type $devType",
                    serial = "0x%08X".format(serial),
                    revision = "$revMaj.$revMin",
                )
            }
            offset += itemLen
        }
        return null
    }

    fun parseBeckhoffAds(data: ByteArray, length: Int): ProtocolMeta? {
        if (length < 28 || data.size < length) return null
        if (data[0] != 0x03.toByte() || data[1] != 0x66.toByte() || data[2] != 0x14.toByte() || data[3] != 0x71.toByte()) {
            return null
        }
        val netId = (16 until 22).joinToString(".") { (data[it].toInt() and 0xFF).toString() }
        val strings = mutableListOf<String>()
        val cur = StringBuilder()
        for (i in 24 until length) {
            val ch = data[i].toInt() and 0xFF
            if (ch in 32..126) {
                cur.append(ch.toChar())
            } else {
                if (cur.length >= 3) strings.add(cur.toString())
                cur.clear()
            }
        }
        if (cur.length >= 3) strings.add(cur.toString())
        return ProtocolMeta(
            source = "Beckhoff ADS",
            vendor = "Beckhoff",
            category = "PLC",
            amsNetId = netId,
            stationName = strings.firstOrNull() ?: "TwinCAT ($netId)",
            deviceType = if (strings.size > 1) strings.drop(1).take(2).joinToString(" / ") else "TwinCAT Controller",
        )
    }

    fun parseSlmpResponse(data: ByteArray, length: Int): ProtocolMeta? {
        if (length < 11 || data.size < length) return null
        if (data[0] != 0xD0.toByte() || data[1] != 0x00.toByte()) return null
        val hdr = ByteBuffer.wrap(data, 7, 4).order(ByteOrder.LITTLE_ENDIAN)
        val dataLen = hdr.short.toInt() and 0xFFFF
        val endCode = hdr.short.toInt() and 0xFFFF
        if (endCode != 0 || dataLen < 2) return null
        val text = cleanAscii(data, 11, maxOf(0, minOf(length - 11, dataLen - 2)))
        return ProtocolMeta(
            source = "Mitsubishi SLMP",
            vendor = "Mitsubishi Electric",
            category = "PLC",
            deviceType = if (text.isNotEmpty()) text.take(60) else "MELSEC CPU",
        )
    }
}
