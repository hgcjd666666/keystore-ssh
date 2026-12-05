package com.dsh.keystore

import java.io.ByteArrayInputStream
import java.nio.charset.StandardCharsets
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.PKCS8EncodedKeySpec
import java.util.Base64

/**
 * APK 签名材料的解析与签名。
 *
 * 只做 v2/v3 签名需要的那一层：私钥（PKCS#8）对签名块做一次 RSA/ECDSA 运算。
 * v1（JAR 签名）对每个 entry 各签一次，本项目明确不支持。
 */
object ApkKey {

    /** 剥离 PEM 头尾、按 Base64 解出 DER */
    fun decodePem(pem: String): ByteArray {
        val b64 = StringBuilder()
        for (line in pem.split("\n")) {
            val t = line.trim()
            if (t.isEmpty() || t.startsWith("-----")) continue
            b64.append(t)
        }
        return Base64.getDecoder().decode(b64.toString())
    }

    /** 私钥字节：PEM（PKCS#8）或 DER（platform.pk8 就是 DER）→ PrivateKey */
    fun parsePrivateKey(data: ByteArray): PrivateKey {
        val der = if (looksPem(data)) decodePem(String(data, StandardCharsets.US_ASCII)) else data
        for (alg in arrayOf("RSA", "EC")) {
            try {
                return KeyFactory.getInstance(alg).generatePrivate(PKCS8EncodedKeySpec(der))
            } catch (t: Throwable) {
                // 换个算法再试
            }
        }
        throw IllegalArgumentException("不是 PKCS#8 RSA/EC 私钥")
    }

    /** 私钥 PEM（PKCS#8，RSA 或 EC）→ PrivateKey */
    fun parsePrivateKey(pem: String): PrivateKey {
        val der = decodePem(pem)
        for (alg in arrayOf("RSA", "EC")) {
            try {
                return KeyFactory.getInstance(alg).generatePrivate(PKCS8EncodedKeySpec(der))
            } catch (t: Throwable) {
                // 换个算法再试
            }
        }
        throw IllegalArgumentException("不是 PKCS#8 RSA/EC 私钥")
    }

    /** 证书链字节：PEM 或 DER（单张）都能读 */
    fun parseChain(data: ByteArray): List<X509Certificate> {
        val cf = CertificateFactory.getInstance("X.509")
        val out = ArrayList<X509Certificate>()
        for (o in cf.generateCertificates(ByteArrayInputStream(data))) {
            out.add(o as X509Certificate)
        }
        return out
    }

    /** 证书链 PEM（可多张）→ 证书列表 */
    fun parseChain(pem: String): List<X509Certificate> = parseChain(pem.toByteArray(StandardCharsets.UTF_8))

    private fun looksPem(data: ByteArray): Boolean {
        val head = String(data, 0, minOf(data.size, 64), StandardCharsets.US_ASCII)
        return head.contains("-----BEGIN")
    }

    /** 按私钥算法给出 v2/v3 用的签名算法名 */
    fun sigAlgFor(key: PrivateKey): String = when (key.algorithm) {
        "RSA" -> "SHA256withRSA"
        "EC" -> "SHA256withECDSA"
        else -> throw IllegalArgumentException("不支持的签名算法: " + key.algorithm)
    }

    /** 用公钥验证签名（导入时校验私钥与证书是否配对） */
    fun verify(pub: java.security.PublicKey, alg: String, data: ByteArray, sig: ByteArray): Boolean = try {
        val v = Signature.getInstance(alg)
        v.initVerify(pub)
        v.update(data)
        v.verify(sig)
    } catch (t: Throwable) {
        false
    }

    /** 对签名块做一次私钥运算，返回 DER 编码签名（v2/v3 要的就是这个） */
    fun sign(key: PrivateKey, alg: String, data: ByteArray): ByteArray {
        val s = Signature.getInstance(alg)
        s.initSign(key)
        s.update(data)
        return s.sign()
    }

    /** 证书展示名：subject 的 CN，取不到就退回完整 DN */
    fun subjectOf(cert: X509Certificate): String {
        val dn = cert.subjectX500Principal.name
        for (part in dn.split(",")) {
            val p = part.trim()
            if (p.startsWith("CN=")) return p.substring(3)
        }
        return dn
    }

    /** 证书 SHA-256 十六进制指纹（Android Studio 里签名的那个） */
    fun fingerprintOf(cert: X509Certificate): String {
        val d = MessageDigest.getInstance("SHA-256").digest(cert.encoded)
        val sb = StringBuilder()
        for (i in d.indices) {
            if (i > 0) sb.append(":")
            sb.append(String.format("%02X", d[i]))
        }
        return sb.toString()
    }
}
