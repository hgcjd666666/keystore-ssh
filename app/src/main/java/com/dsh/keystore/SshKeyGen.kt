package com.dsh.keystore

import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.interfaces.ECPrivateKey
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.Base64

/**
 * 生成 SSH 密钥对，编码成 OpenSSH 标准格式（ssh 客户端可直接用）。
 * 纯 JDK 实现，无 Android 依赖，桌面上可独立验证。
 *
 *   优先 Ed25519（现代默认推荐：短、快、无曲线参数陷阱）；
 *   运行环境不支持时自动回退 ECDSA P-256。
 */
object SshKeyGen {

    class Result(
        @JvmField val algo: String,
        @JvmField val privatePem: String,
        @JvmField val publicLine: String,
        @JvmField val fingerprintHex: String,
    )

    /** 优先 ed25519，失败回退 ecdsa */
    @JvmStatic
    fun generate(comment: String, rnd: SecureRandom): Result = try {
        ed25519(comment, rnd)
    } catch (t: Throwable) {
        ecdsa(comment, rnd)
    }

    // ---------------------------------------------------------------- Ed25519

    fun ed25519(comment: String, rnd: SecureRandom): Result {
        // 用 BouncyCastle 的低层 API：直接拿 32 字节 seed 和 32 字节压缩公钥，
        // 不经过 JCA provider（Android 的 Conscrypt 不保证有 Ed25519 KeyPairGenerator）。
        val priv = org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters(rnd)
        val seed = priv.encoded
        val pub = priv.generatePublicKey().encoded

        val priv64 = ByteArray(64)                           // openssh 的 ed25519 私钥 = seed||pub
        System.arraycopy(seed, 0, priv64, 0, 32)
        System.arraycopy(pub, 0, priv64, 32, 32)

        val pkBlob = ByteArrayOutputStream()
        write(pkBlob, "ssh-ed25519")
        write(pkBlob, pub)
        val pubBlob = pkBlob.toByteArray()

        val sec = ByteArrayOutputStream()
        val check = rnd.nextInt()
        u32(sec, check)
        u32(sec, check)
        write(sec, "ssh-ed25519")
        write(sec, pub)
        write(sec, priv64)
        write(sec, comment)
        pad8(sec)

        return pkg("Ed25519", pubBlob, sec.toByteArray(), "ssh-ed25519", comment)
    }

    // ---------------------------------------------------------------- ECDSA P-256

    fun ecdsa(comment: String, rnd: SecureRandom): Result {
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec("secp256r1"), rnd)
        val kp = kpg.generateKeyPair()

        val pubKey = kp.public as ECPublicKey
        val privKey = kp.private as ECPrivateKey

        val q = ByteArray(65)                     // 04 || X || Y
        q[0] = 0x04
        System.arraycopy(fixed(pubKey.w.affineX, 32), 0, q, 1, 32)
        System.arraycopy(fixed(pubKey.w.affineY, 32), 0, q, 33, 32)
        val d = fixed(privKey.s, 32)

        val pkBlob = ByteArrayOutputStream()
        write(pkBlob, "ecdsa-sha2-nistp256")
        write(pkBlob, "nistp256")
        write(pkBlob, q)
        val pubBlob = pkBlob.toByteArray()

        val sec = ByteArrayOutputStream()
        val check = rnd.nextInt()
        u32(sec, check)
        u32(sec, check)
        write(sec, "ecdsa-sha2-nistp256")
        write(sec, "nistp256")
        write(sec, q)
        write(sec, d)
        write(sec, comment)
        pad8(sec)

        return pkg("ECDSA-P256", pubBlob, sec.toByteArray(), "ecdsa-sha2-nistp256", comment)
    }

    // ---------------------------------------------------------------- 组装 openssh-key-v1

    private fun pkg(algo: String, pubBlob: ByteArray, privSection: ByteArray,
                    keyType: String, comment: String): Result {
        val out = ByteArrayOutputStream()
        val magic = "openssh-key-v1\u0000".toByteArray(StandardCharsets.US_ASCII)
        out.write(magic, 0, magic.size)
        write(out, "none")   // ciphername
        write(out, "none")   // kdfname
        write(out, "")       // kdfoptions
        u32(out, 1)          // nkeys
        write(out, pubBlob)
        write(out, privSection)

        val b64 = Base64.getEncoder().encodeToString(out.toByteArray())
        val pem = StringBuilder("-----BEGIN OPENSSH PRIVATE KEY-----\n")
        var i = 0
        while (i < b64.length) {
            val end = minOf(i + 70, b64.length)
            pem.append(b64, i, end).append("\n")
            i = end
        }
        pem.append("-----END OPENSSH PRIVATE KEY-----\n")

        val pub = keyType + " " + Base64.getEncoder().encodeToString(pubBlob) +
                (if (comment.isEmpty()) "" else " " + comment)

        return Result(algo, pem.toString(), pub, sha256Hex(pubBlob))
    }

    fun pad8(sec: ByteArrayOutputStream) {
        val padLen = 8 - (sec.size() % 8)
        for (i in 1..padLen) sec.write(i)
    }

    fun fixed(v: BigInteger, len: Int): ByteArray {
        val b = v.toByteArray()
        if (b.size == len) return b
        val out = ByteArray(len)
        if (b.size > len) {
            System.arraycopy(b, b.size - len, out, 0, len)
        } else {
            System.arraycopy(b, 0, out, len - b.size, b.size)
        }
        return out
    }

    fun u32(o: ByteArrayOutputStream, v: Int) {
        o.write((v ushr 24) and 0xff)
        o.write((v ushr 16) and 0xff)
        o.write((v ushr 8) and 0xff)
        o.write(v and 0xff)
    }

    fun write(o: ByteArrayOutputStream, b: ByteArray) {
        u32(o, b.size)
        o.write(b, 0, b.size)
    }

    fun write(o: ByteArrayOutputStream, s: String) {
        write(o, s.toByteArray(StandardCharsets.UTF_8))
    }

    fun sha256Hex(d: ByteArray): String = try {
        val h = java.security.MessageDigest.getInstance("SHA-256").digest(d)
        val sb = StringBuilder()
        for (b in h) sb.append(String.format("%02x", b))
        sb.toString()
    } catch (e: Exception) {
        "?"
    }

    // ---------------------------------------------------------------- 桌面自验证

    /** java -cp . com.dsh.keystore.SshKeyGen out_dir —— 用 ssh-keygen -y 校验编码 */
    @JvmStatic
    fun main(args: Array<String>) {
        val r = generate("demo@keystore-test", SecureRandom())
        if (args.isNotEmpty()) {
            val dir = java.nio.file.Paths.get(args[0])
            java.nio.file.Files.write(dir.resolve("id_key"), r.privatePem.toByteArray(StandardCharsets.UTF_8))
            java.nio.file.Files.write(dir.resolve("id_key.pub"),
                    (r.publicLine + "\n").toByteArray(StandardCharsets.UTF_8))
        }
        println("ALGO " + r.algo)
        println(r.publicLine)
    }
}
