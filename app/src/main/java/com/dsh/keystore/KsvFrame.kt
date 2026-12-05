package com.dsh.keystore

import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets

/**
 * KSV 帧协议 v1 的 Kotlin 编解码。规范见仓库根 PROTOCOL.md，三端实现必须一致。
 *
 * 帧头 16 字节（大端）：
 *   0..2   "KSV"
 *   3      version = 1
 *   4      opcode
 *   5      status（请求必须 0）
 *   6..7   flags（必须 0）
 *   8..11  request_id
 *   12..15 payload_len（<= 1 MiB）
 * payload 是 TLV 序列：tag(1) | len(2 大端) | value(len)，未知 tag 跳过。
 *
 * agent ↔ App 之间：Intent extra [EXTRA] 是 base64(完整请求帧)，App 把完整响应帧的
 * 原始字节写回 abstract socket（不 base64、不按行切）。
 */
object KsvFrame {

    const val MAGIC0 = 0x4B
    const val MAGIC1 = 0x53
    const val MAGIC2 = 0x56
    const val VERSION = 0x01
    const val HDR_LEN = 16

    const val MAX_PAYLOAD = 1 shl 20
    const val MAX_DATA = 32 * 1024
    const val MAX_SIG = 16 * 1024
    const val MAX_CERT = 16 * 1024
    const val MAX_TLV = 64

    /** Intent extra 名：base64 编码的完整请求帧 */
    const val EXTRA = "ksv"
    /** Intent extra 名：回传用的 abstract socket 名，带 @ 前缀 */
    const val EXTRA_SOCK = "sock"

    // ---- opcode
    const val OP_HELLO = 0x01
    const val OP_SIGN = 0x02
    const val OP_CERT = 0x03
    const val OP_PING = 0x04
    const val OP_BYE = 0x10
    const val OP_SIGN_OK = 0x80
    const val OP_CERT_OK = 0x81
    const val OP_PING_OK = 0x82
    const val OP_HELLO_OK = 0x83
    const val OP_ERR = 0xFF

    // ---- status
    const val OK = 0x00
    const val EBADREQ = 0x01
    const val EOPNOTSUPP = 0x02
    const val ENOKEY = 0x03
    const val EALG = 0x04
    const val EDENIED = 0x05
    const val ETIMEOUT = 0x06
    const val EINTERNAL = 0x07
    const val ETOOBIG = 0x08
    const val EPEER = 0x09
    const val EVERSION = 0x0A

    /** 请求未通过校验（如 SSH 服务器身份对不上）——拒绝执行，但不代表内部出错 */
    const val EVERIFY = 0x0B

    // ---- tag
    const val TAG_ALG = 0x01
    const val TAG_KEY = 0x02
    const val TAG_DATA = 0x03
    const val TAG_SIG = 0x04
    const val TAG_SCOPE = 0x05
    const val TAG_PEER = 0x06
    const val TAG_HOSTKEY = 0x07
    const val TAG_SESSION_ID = 0x08
    const val TAG_BIND_SIG = 0x09
    const val TAG_TARGET = 0x0A
    const val TAG_CERT = 0x0B
    const val TAG_MSG = 0x0C
    const val TAG_CLIENT = 0x0D
    const val TAG_REASON = 0x0E
    const val TAG_PUBBLOB = 0x10

    // ---- SCOPE 位图
    const val SCOPE_SSH = 0x01
    const val SCOPE_APK = 0x02

    // ------------------------------------------------------------ 编解码

    fun encode(opcode: Int, status: Int, requestId: Int, tlv: ByteArray): ByteArray {
        val out = ByteArray(HDR_LEN + tlv.size)
        out[0] = MAGIC0.toByte()
        out[1] = MAGIC1.toByte()
        out[2] = MAGIC2.toByte()
        out[3] = VERSION.toByte()
        out[4] = opcode.toByte()
        out[5] = status.toByte()
        out[6] = 0
        out[7] = 0
        putBe32(out, 8, requestId)
        putBe32(out, 12, tlv.size)
        System.arraycopy(tlv, 0, out, HDR_LEN, tlv.size)
        return out
    }

    /** 解不出来就返回 null：调用方一律按 EBADREQ 处理，不要猜 */
    fun decode(b: ByteArray): Frame? {
        if (b.size < HDR_LEN) return null
        if ((b[0].toInt() and 0xFF) != MAGIC0) return null
        if ((b[1].toInt() and 0xFF) != MAGIC1) return null
        if ((b[2].toInt() and 0xFF) != MAGIC2) return null
        if ((b[3].toInt() and 0xFF) != VERSION) return null
        if (be16(b, 6) != 0) return null
        val opcode = b[4].toInt() and 0xFF
        val status = b[5].toInt() and 0xFF
        val rid = be32(b, 8)
        val len = be32(b, 12)
        if (len < 0 || len > MAX_PAYLOAD || HDR_LEN + len > b.size) return null
        val fields = parseTlv(b, HDR_LEN, len) ?: return null
        return Frame(opcode, status, rid, fields)
    }

    fun statusName(s: Int): String = when (s) {
        OK -> "OK"
        EBADREQ -> "EBADREQ"
        EOPNOTSUPP -> "EOPNOTSUPP"
        ENOKEY -> "ENOKEY"
        EALG -> "EALG"
        EDENIED -> "EDENIED"
        ETIMEOUT -> "ETIMEOUT"
        EINTERNAL -> "EINTERNAL"
        ETOOBIG -> "ETOOBIG"
        EPEER -> "EPEER"
        EVERSION -> "EVERSION"
        EVERIFY -> "EVERIFY"
        else -> "E?" + s
    }

    fun opcodeName(o: Int): String = when (o) {
        OP_HELLO -> "HELLO"
        OP_SIGN -> "SIGN"
        OP_CERT -> "CERT"
        OP_PING -> "PING"
        OP_BYE -> "BYE"
        OP_SIGN_OK -> "SIGN_OK"
        OP_CERT_OK -> "CERT_OK"
        OP_PING_OK -> "PING_OK"
        OP_HELLO_OK -> "HELLO_OK"
        OP_ERR -> "ERR"
        else -> "OP?" + o
    }

    // ------------------------------------------------------------ 内部

    private fun parseTlv(b: ByteArray, off: Int, len: Int): Map<Int, List<ByteArray>>? {
        val map = HashMap<Int, MutableList<ByteArray>>()
        var pos = off
        val end = off + len
        var n = 0
        while (pos < end) {
            if (pos + 3 > end) return null
            val tag = b[pos].toInt() and 0xFF
            val vlen = ((b[pos + 1].toInt() and 0xFF) shl 8) or (b[pos + 2].toInt() and 0xFF)
            pos += 3
            if (pos + vlen > end) return null
            if (++n > MAX_TLV) return null
            map.getOrPut(tag) { ArrayList() }.add(b.copyOfRange(pos, pos + vlen))
            pos += vlen
        }
        if (pos != end) return null
        return map
    }

    private fun be16(b: ByteArray, off: Int): Int =
        ((b[off].toInt() and 0xFF) shl 8) or (b[off + 1].toInt() and 0xFF)

    private fun be32(b: ByteArray, off: Int): Int =
        ((b[off].toInt() and 0xFF) shl 24) or
        ((b[off + 1].toInt() and 0xFF) shl 16) or
        ((b[off + 2].toInt() and 0xFF) shl 8) or
        (b[off + 3].toInt() and 0xFF)

    private fun putBe32(b: ByteArray, off: Int, v: Int) {
        b[off] = (v ushr 24).toByte()
        b[off + 1] = (v ushr 16).toByte()
        b[off + 2] = (v ushr 8).toByte()
        b[off + 3] = v.toByte()
    }
}

/** 解出来的帧：opcode / status / request_id + 已展开的 TLV */
class Frame(
    val opcode: Int,
    val status: Int,
    val requestId: Int,
    private val fields: Map<Int, List<ByteArray>>
) {
    fun all(tag: Int): List<ByteArray> = fields[tag] ?: emptyList()

    fun bytes(tag: Int): ByteArray? = fields[tag]?.firstOrNull()

    fun str(tag: Int): String? = bytes(tag)?.let { String(it, StandardCharsets.UTF_8) }

    fun u8(tag: Int): Int = (bytes(tag)?.firstOrNull()?.toInt() ?: 0) and 0xFF

    fun has(tag: Int): Boolean = fields.containsKey(tag)
}

/** TLV 构造器：链式 append，最后 build() */
class Tlv {
    private val out = ByteArrayOutputStream()

    fun put(tag: Int, value: ByteArray): Tlv {
        out.write(tag and 0xFF)
        out.write((value.size ushr 8) and 0xFF)
        out.write(value.size and 0xFF)
        out.write(value)
        return this
    }

    fun putStr(tag: Int, s: String): Tlv = put(tag, s.toByteArray(StandardCharsets.UTF_8))

    fun putU8(tag: Int, v: Int): Tlv = put(tag, byteArrayOf((v and 0xFF).toByte()))

    fun build(): ByteArray = out.toByteArray()
}
