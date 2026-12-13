package com.dsh.keystore

import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.EOFException
import java.io.IOException
import java.nio.charset.StandardCharsets

/**
 * ssh-agent 协议的最小实现（Ed25519，多把 key）。
 *
 * 报文：uint32 length | byte type | payload
 *   11 SSH2_AGENTC_REQUEST_IDENTITIES -> 12 SSH2_AGENT_IDENTITIES_ANSWER（n 条 blob+comment）
 *   13 SSH2_AGENTC_SIGN_REQUEST       -> 14 SSH2_AGENT_SIGN_RESPONSE
 *   失败回 5 SSH_AGENT_FAILURE
 *
 * 选钥匙的方式：SIGN_REQUEST 里带着公钥 blob，用它反查库里的私钥条目。
 * 请求方指名的是公钥，私钥始终留在 Keystore 里。
 */
object SshAgentProtocol {

    const val SSH_AGENT_FAILURE = 5
    const val SSH_AGENT_SUCCESS = 6
    const val SSH2_AGENTC_REQUEST_IDENTITIES = 11
    const val SSH2_AGENT_IDENTITIES_ANSWER = 12
    const val SSH2_AGENTC_SIGN_REQUEST = 13
    const val SSH2_AGENT_SIGN_RESPONSE = 14

    const val ED25519 = "ssh-ed25519"
    const val HOSTBOUND = "publickey-hostbound-v00@openssh.com"

    // ---------------------------------------------------------------- 读写

    @JvmStatic
    fun readPacket(input: DataInputStream): ByteArray {
        val len = input.readInt()
        if (len <= 0 || len > (1 shl 20)) throw IOException("bad packet length " + len)
        val buf = ByteArray(len)
        input.readFully(buf)
        return buf
    }

    @JvmStatic
    fun writePacket(out: DataOutputStream, typeAndPayload: ByteArray) {
        out.writeInt(typeAndPayload.size)
        out.write(typeAndPayload)
        out.flush()
    }

    private fun op(type: Int): ByteArray = byteArrayOf(type.toByte())

    // ---------------------------------------------------------------- 消息构造

    /**
     * 多把钥匙的身份应答。
     * comments 为空或长度不匹配时按空串填充，协议上 comment 只用于展示。
     */
    @JvmStatic
    fun identitiesAnswer(pubBlobs: List<ByteArray>, comments: List<String>?): ByteArray {
        val b = ByteArrayOutputStream()
        b.write(SSH2_AGENT_IDENTITIES_ANSWER)
        u32(b, pubBlobs.size)
        for (i in pubBlobs.indices) {
            b.write(string(pubBlobs[i]))
            val c = if (comments != null && i < comments.size) comments[i] else ""
            b.write(string(c ?: ""))
        }
        return b.toByteArray()
    }

    @JvmStatic
    fun identitiesAnswerEmpty(): ByteArray {
        val b = ByteArrayOutputStream()
        b.write(SSH2_AGENT_IDENTITIES_ANSWER)
        u32(b, 0)
        return b.toByteArray()
    }

    @JvmStatic
    fun signResponse(signature: ByteArray): ByteArray {
        val b = ByteArrayOutputStream()
        b.write(SSH2_AGENT_SIGN_RESPONSE)
        b.write(string(signature))
        return b.toByteArray()
    }

    @JvmStatic
    fun failure(): ByteArray = op(SSH_AGENT_FAILURE)

    // ---------------------------------------------------------------- 解析

    class SignRequest {
        @JvmField var keyBlob: ByteArray = ByteArray(0)
        @JvmField var data: ByteArray = ByteArray(0)
        @JvmField var flags: Long = 0
        @JvmField var keyType: String = ""
    }

    @JvmStatic
    fun parseSignRequest(packet: ByteArray): SignRequest {
        val r = Reader(packet, 1)   // 跳过 type 字节
        val s = SignRequest()
        s.keyBlob = r.string()
        s.data = r.string()
        s.flags = r.u32()
        if (!r.atEnd()) throw IOException("trailing sign request fields")
        s.keyType = keyTypeOf(s.keyBlob)
        return s
    }

    /** 从 key blob 里取算法名（第一个 string） */
    @JvmStatic
    fun keyTypeOf(keyBlob: ByteArray): String = try {
        String(Reader(keyBlob, 0).string(), StandardCharsets.US_ASCII)
    } catch (e: Exception) {
        ""
    }

    /** 把公钥 blob 的算法名换回标准 ssh-ed25519（用于比对） */
    @JvmStatic
    fun normalizeKeyBlob(keyBlob: ByteArray): ByteArray {
        val t = keyTypeOf(keyBlob)
        if (t != HOSTBOUND) return keyBlob
        return try {
            val r = Reader(keyBlob, 0)
            r.string()                       // 丢掉原算法名
            val rest = r.remaining()
            val b = ByteArrayOutputStream()
            b.write(string(ED25519.toByteArray(StandardCharsets.US_ASCII)))
            b.write(rest)
            b.toByteArray()
        } catch (e: Exception) {
            keyBlob
        }
    }

    /** 待签认证报文必须属于已验签的会话、服务器和本次所选公钥。 */
    @JvmStatic
    fun matchesHostboundRequest(
        data: ByteArray, sessionId: ByteArray, hostkey: ByteArray, publicKey: ByteArray,
    ): Boolean = try {
        val r = Reader(data, 0)
        r.string().contentEquals(sessionId) &&
            r.u8() == 50 &&
            r.string().isNotEmpty() &&
            r.string().contentEquals("ssh-connection".toByteArray(StandardCharsets.US_ASCII)) &&
            r.string().contentEquals(HOSTBOUND.toByteArray(StandardCharsets.US_ASCII)) &&
            r.u8() == 1 &&
            r.string().contentEquals(ED25519.toByteArray(StandardCharsets.US_ASCII)) &&
            r.string().contentEquals(publicKey) &&
            r.string().contentEquals(hostkey) && r.atEnd()
    } catch (e: Exception) {
        false
    }

    /** 用 Ed25519 seed 对 data 签名，返回 agent 的签名 blob */
    @JvmStatic
    fun ed25519Signature(seed32: ByteArray, data: ByteArray, keyTypeForName: String?): ByteArray {
        val priv = org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters(seed32, 0)
        val signer = org.bouncycastle.crypto.signers.Ed25519Signer()
        signer.init(true, priv)
        signer.update(data, 0, data.size)
        val raw = signer.generateSignature()      // 64 字节
        if (raw.size != 64) throw IllegalStateException("bad ed25519 signature length " + raw.size)

        val name = if (!keyTypeForName.isNullOrEmpty()) keyTypeForName else ED25519
        val b = ByteArrayOutputStream()
        b.write(string(name.toByteArray(StandardCharsets.US_ASCII)))
        b.write(string(raw))
        return b.toByteArray()
    }

    // ---------------------------------------------------------------- 编码工具

    @JvmStatic
    fun string(v: ByteArray): ByteArray {
        val b = ByteArrayOutputStream()
        u32(b, v.size)
        b.write(v)
        return b.toByteArray()
    }

    @JvmStatic
    fun string(v: String): ByteArray = string(v.toByteArray(StandardCharsets.UTF_8))

    @JvmStatic
    fun u32(b: ByteArrayOutputStream, v: Int) {
        b.write((v ushr 24) and 0xff)
        b.write((v ushr 16) and 0xff)
        b.write((v ushr 8) and 0xff)
        b.write(v and 0xff)
    }

    /** 极简 SSH 二进制读者 */
    class Reader(private val buf: ByteArray, private var pos: Int) {

        fun u8(): Int {
            if (pos + 1 > buf.size) throw EOFException()
            return buf[pos++].toInt() and 0xff
        }

        fun u32(): Long {
            if (pos + 4 > buf.size) throw EOFException()
            val v = ((buf[pos].toLong() and 0xff) shl 24) or
                    ((buf[pos + 1].toLong() and 0xff) shl 16) or
                    ((buf[pos + 2].toLong() and 0xff) shl 8) or
                    (buf[pos + 3].toLong() and 0xff)
            pos += 4
            return v
        }

        fun string(): ByteArray {
            val len = u32().toInt()
            if (len < 0 || len > buf.size - pos) throw EOFException()
            val out = ByteArray(len)
            System.arraycopy(buf, pos, out, 0, len)
            pos += len
            return out
        }

        fun atEnd(): Boolean = pos == buf.size

        fun remaining(): ByteArray {
            val out = ByteArray(buf.size - pos)
            System.arraycopy(buf, pos, out, 0, out.size)
            pos = buf.size
            return out
        }
    }
}
