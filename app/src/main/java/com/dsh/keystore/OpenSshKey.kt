package com.dsh.keystore

import java.nio.charset.StandardCharsets
import java.util.Base64

/** 从 OpenSSH 私钥 PEM 里取出 Ed25519 的 32 字节 seed / 公钥 blob */
object OpenSshKey {

    private val MAGIC = "openssh-key-v1\u0000".toByteArray(StandardCharsets.US_ASCII)

    private fun decodePem(pem: String): ByteArray {
        val b64 = StringBuilder()
        for (line in pem.split("\n")) {
            val t = line.trim()
            if (t.isEmpty() || t.startsWith("-----")) continue
            b64.append(t)
        }
        return Base64.getDecoder().decode(b64.toString())
    }

    private fun open(pem: String): SshAgentProtocol.Reader {
        val raw = decodePem(pem)
        if (raw.size < MAGIC.size) throw IllegalArgumentException("key too short")
        for (i in MAGIC.indices) {
            if (raw[i] != MAGIC[i]) throw IllegalArgumentException("not openssh-key-v1")
        }
        return SshAgentProtocol.Reader(raw, MAGIC.size)
    }

    /** 32 字节 Ed25519 seed（BouncyCastle 用它签名） */
    fun parseEd25519Seed(pem: String): ByteArray {
        val r = open(pem)
        val cipher = String(r.string(), StandardCharsets.US_ASCII)
        val kdf = String(r.string(), StandardCharsets.US_ASCII)
        r.string()                          // kdfoptions
        val nkeys = r.u32()
        if ("none" != cipher || "none" != kdf) {
            throw IllegalArgumentException("encrypted key not supported: cipher=" + cipher)
        }
        if (nkeys != 1L) throw IllegalArgumentException("nkeys=" + nkeys)
        r.string()                          // public blob
        val priv = r.string()               // private section

        val pr = SshAgentProtocol.Reader(priv, 0)
        pr.u32()                            // checkint1
        pr.u32()                            // checkint2
        val keyType = String(pr.string(), StandardCharsets.US_ASCII)
        if (SshAgentProtocol.ED25519 != keyType) {
            throw IllegalArgumentException("not ed25519: " + keyType)
        }
        pr.string()                         // pub 32B
        val priv64 = pr.string()            // seed(32) || pub(32)
        if (priv64.size != 64) throw IllegalArgumentException("bad ed25519 priv len " + priv64.size)
        val seed = ByteArray(32)
        System.arraycopy(priv64, 0, seed, 0, 32)
        return seed
    }

    /** 公钥 blob（ssh-ed25519 | pub32），用来和 agent 请求里的 key blob 比对 */
    fun parsePublicBlob(pem: String): ByteArray {
        val r = open(pem)
        r.string()   // cipher
        r.string()   // kdf
        r.string()   // kdfopts
        r.u32()      // nkeys
        return r.string()
    }

    /**
     * 用 seed 推导公钥，和 public blob 里那段比对。
     * PEM 的 public 段和 private 段理论上可以互相不一致（改坏或伪造的文件），
     * 那样导入后列表里显示的公钥和真正能签的私钥对不上，服务器永远不认。
     */
    fun verifySeedMatchesBlob(seed: ByteArray, pubBlob: ByteArray): Boolean = try {
        val r = SshAgentProtocol.Reader(pubBlob, 0)
        if (String(r.string(), StandardCharsets.US_ASCII) != SshAgentProtocol.ED25519) {
            false
        } else {
            val pub = r.string()
            val derived = org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters(seed, 0)
                .generatePublicKey().encoded
            pub.contentEquals(derived)
        }
    } catch (t: Throwable) {
        false
    }

    /**
     * 私钥里附带的 comment（authorized_keys 里公钥行末尾那段）。
     * OpenSSH 把它放在私有段：checkint1 | checkint2 | keytype | pub | priv | comment。
     * 拿不到就返回空串，不影响导入。
     */
    fun parseComment(pem: String): String = try {
        val r = open(pem)
        r.string()   // cipher
        r.string()   // kdf
        r.string()   // kdfopts
        r.u32()      // nkeys
        r.string()   // public blob
        val priv = r.string()

        val pr = SshAgentProtocol.Reader(priv, 0)
        pr.u32()     // checkint1
        pr.u32()     // checkint2
        val keyType = String(pr.string(), StandardCharsets.US_ASCII)
        pr.string()                  // pub
        if (SshAgentProtocol.ED25519 == keyType) {
            pr.string()              // 64B seed+pub
        } else if (keyType.startsWith("ecdsa-sha2-")) {
            pr.string()              // curve name
            pr.string()              // Q
            pr.string()              // d
        } else {
            ""
        }
        String(pr.string(), StandardCharsets.UTF_8).trim()
    } catch (t: Throwable) {
        ""
    }
}
