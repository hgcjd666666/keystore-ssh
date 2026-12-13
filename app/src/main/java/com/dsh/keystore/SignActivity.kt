package com.dsh.keystore

import android.app.Activity
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.Build
import android.os.Bundle
import android.os.CancellationSignal
import java.nio.charset.StandardCharsets
import java.util.Base64
import javax.crypto.Cipher

/**
 * 签名 Activity —— 由 root 侧的 agent 用 am start 拉起。
 *
 * 通信完全按 PROTOCOL.md 的 KSV 帧协议：
 *
 *   Intent extra "ksv"   完整请求帧的 base64（16 字节头 + TLV）
 *   Intent extra "sock"  回传用的 abstract socket 名（带前导 @）
 *
 *   App 解析帧 → 查条目 → 指纹 → 解封私钥 → 签名 → 把完整响应帧的原始字节写回 socket。
 *
 * 一个请求分两种 scope：
 *   SCOPE_SSH  TAG_PUBBLOB 定位条目，并带 HOSTKEY / SESSION_ID / BIND_SIG 做服务器身份校验
 *   SCOPE_APK  TAG_KEY（条目的 id 或 label）+ TAG_ALG + TAG_DATA
 *
 * 没有界面。指纹通过才签名，私钥只活到签名结束。
 */
class SignActivity : Activity() {

    private var started = false

    /** 当前请求的 request_id，响应原样回填 */
    private var reqId = 0

    /** 回传用的 abstract socket 名；空表示没地方回 */
    private var sockPath: String? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
    }

    override fun onResume() {
        super.onResume()
        if (started) return
        started = true
        try {
            handle()
        } catch (t: Throwable) {
            fail(KsvFrame.EINTERNAL, "exception: " + t)
        }
    }

    // ---------------------------------------------------------------- 分发

    private fun handle() {
        val i = intent ?: run { finish(); return }
        sockPath = i.getStringExtra(KsvFrame.EXTRA_SOCK)
        val b64 = i.getStringExtra(KsvFrame.EXTRA)
        if (b64.isNullOrEmpty()) {
            fail(KsvFrame.EBADREQ, "missing extra " + KsvFrame.EXTRA)
            return
        }
        val raw = try {
            Base64.getDecoder().decode(b64)
        } catch (t: Throwable) {
            fail(KsvFrame.EBADREQ, "bad base64: " + t)
            return
        }
        val f = KsvFrame.decode(raw)
        if (f == null) {
            fail(KsvFrame.EBADREQ, "bad frame " + raw.size + "B")
            return
        }
        reqId = f.requestId
        when (f.opcode) {
            KsvFrame.OP_SIGN -> handleSign(f)
            KsvFrame.OP_CERT -> handleCert(f)
            else -> fail(KsvFrame.EOPNOTSUPP, "opcode " + f.opcode)
        }
    }

    private fun handleSign(f: Frame) {
        val scope = f.u8(KsvFrame.TAG_SCOPE)
        val data = f.bytes(KsvFrame.TAG_DATA)
        if (data == null || data.isEmpty()) {
            fail(KsvFrame.EBADREQ, "missing data")
            return
        }
        if (data.size > KsvFrame.MAX_DATA) {
            fail(KsvFrame.ETOOBIG, "data " + data.size + "B")
            return
        }
        if (isDeviceLocked()) {
            fail(KsvFrame.ETIMEOUT, "设备已锁定，请解锁后重试")
            return
        }
        when {
            scope and KsvFrame.SCOPE_SSH != 0 -> handleSsh(f, data)
            scope and KsvFrame.SCOPE_APK != 0 -> handleApk(f, data)
            else -> fail(KsvFrame.EBADREQ, "unknown scope " + scope)
        }
    }

    // ---------------------------------------------------------------- 证书查询

    /** 只回证书链，不碰私钥、不弹指纹 */
    private fun handleCert(f: Frame) {
        val keyRef = f.str(KsvFrame.TAG_KEY)
        if (keyRef.isNullOrEmpty()) {
            fail(KsvFrame.EBADREQ, "missing key")
            return
        }
        val entry = KeyVault.findById(this, keyRef) ?: KeyVault.findByLabel(this, keyRef)
        if (entry == null || !entry.isApk()) {
            fail(KsvFrame.ENOKEY, "no apk key for " + keyRef)
            return
        }
        val lines = entry.certB64.split("\n").filter { it.isNotEmpty() }
        if (lines.isEmpty()) {
            fail(KsvFrame.ENOKEY, "no cert stored")
            return
        }
        val tlv = Tlv()
        for (line in lines) {
            val der = try {
                Base64.getDecoder().decode(line)
            } catch (t: Throwable) {
                null
            }
            if (der == null) {
                fail(KsvFrame.EINTERNAL, "bad cert base64")
                return
            }
            if (der.size > KsvFrame.MAX_CERT) {
                fail(KsvFrame.ETOOBIG, "cert " + der.size + "B")
                return
            }
            tlv.put(KsvFrame.TAG_CERT, der)
        }
        AgentLog.add("Sign", "证书查询 " + entry.displayLabel() + " -> " + lines.size + " 张")
        fin(KsvFrame.OP_CERT_OK, KsvFrame.OK, tlv)
    }

    // ---------------------------------------------------------------- SSH

    private fun handleSsh(f: Frame, data: ByteArray) {
        val pubBlob = f.bytes(KsvFrame.TAG_PUBBLOB)
        if (pubBlob == null || pubBlob.isEmpty()) {
            fail(KsvFrame.EBADREQ, "missing pub blob")
            return
        }
        val entry = KeyVault.findByBlob(this, pubBlob)
        if (entry == null) {
            fail(KsvFrame.ENOKEY, "no key for " + shortFingerprint(pubBlob))
            return
        }
        AgentLog.add("Sign", "请求签名 key=" + entry.displayLabel() + " data=" + data.size + "B")

        // 请求方 IP 由 agent 从 TCP 对端取，PC 伪造不了（只用于显示）
        val peer = f.str(KsvFrame.TAG_PEER)
        // 服务器 host key 来自 session-bind，附带服务器对 session_id 的签名。
        // 必须验签通过才算"可信来源"——否则 PC 可以随便伪造 hostkey 骗显示。
        val hostkey = f.bytes(KsvFrame.TAG_HOSTKEY)
        val sid = f.bytes(KsvFrame.TAG_SESSION_ID)
        val bindSig = f.bytes(KsvFrame.TAG_BIND_SIG)
        val hostFp = hostFingerprint(hostkey)
        var hostVerified = false
        if (hostkey != null && sid != null && bindSig != null &&
            hostkey.isNotEmpty() && sid.isNotEmpty() && bindSig.isNotEmpty()
        ) {
            hostVerified = verifyBind(hostkey, sid, bindSig)
        }
        AgentLog.add("Sign", "hostkey_fp=" + hostFp + " bind_verified=" + hostVerified)

        // 会话 ID、hostkey、公钥和报文结构必须与本次请求完全一致。
        val dataMatches = sid != null && hostkey != null &&
            SshAgentProtocol.matchesHostboundRequest(data, sid, hostkey, pubBlob)
        AgentLog.add("Sign", "session_request_match=" + dataMatches)

        if (!hostVerified || !dataMatches) {
            // fail closed：确认不了服务器身份就不签。这是"拒绝执行"，不是内部错误
            fail(KsvFrame.EVERIFY, getString(R.string.sign_refused_server))
            return
        }

        val subtitle = if (!peer.isNullOrEmpty())
            getString(R.string.sign_subtitle_ssh, peer, entry.displayLabel()) else null
        val desc = getString(R.string.sign_desc_server_fp, hostFp ?: "null")

        val p = KeyVault.prepareOpen(entry.sealed!!, entry.kek)
        promptAndDo(p, desc, subtitle) { cipher ->
            doSignSsh(cipher, entry, data)
        }
    }

    private fun doSignSsh(cipher: Cipher, entry: KeyVault.Entry, data: ByteArray) {
        try {
            val pemBytes = KeyVault.open(cipher, entry.sealed!!)
            try {
                val pem = String(pemBytes, StandardCharsets.UTF_8)
                val seed = OpenSshKey.parseEd25519Seed(pem)
                try {
                    val sig = SshAgentProtocol.ed25519Signature(seed, data, "ssh-ed25519")
                    fin(KsvFrame.OP_SIGN_OK, KsvFrame.OK, Tlv().put(KsvFrame.TAG_SIG, sig))
                    AgentLog.add("Sign", "已签名 " + data.size + "B key=" + entry.displayLabel())
                } finally {
                    java.util.Arrays.fill(seed, 0.toByte())
                }
            } finally {
                java.util.Arrays.fill(pemBytes, 0.toByte())
            }
        } catch (t: Throwable) {
            fail(KsvFrame.EINTERNAL, "sign failed: " + t)
        }
    }

    // ---------------------------------------------------------------- APK

    private fun handleApk(f: Frame, data: ByteArray) {
        val keyRef = f.str(KsvFrame.TAG_KEY)
        val alg = f.str(KsvFrame.TAG_ALG)
        if (keyRef.isNullOrEmpty() || alg.isNullOrEmpty()) {
            fail(KsvFrame.EBADREQ, "missing key/alg")
            return
        }
        val entry = KeyVault.findById(this, keyRef) ?: KeyVault.findByLabel(this, keyRef)
        if (entry == null || !entry.isApk()) {
            fail(KsvFrame.ENOKEY, "no apk key for " + keyRef)
            return
        }
        AgentLog.add("Sign", "APK 请求签名 label=" + entry.displayLabel() +
                " alg=" + alg + " data=" + data.size + "B")

        val p = KeyVault.prepareOpen(entry.sealed!!, entry.kek)
        val peer = f.str(KsvFrame.TAG_PEER)
        val subtitle = if (!peer.isNullOrEmpty())
            getString(R.string.sign_subtitle_apk, peer, entry.displayLabel()) else null
        val desc = getString(R.string.sign_desc_apk_cert, entry.fingerprint())

        promptAndDo(p, desc, subtitle, getString(R.string.sign_title_apk)) { cipher ->
            doSignApk(cipher, entry, alg, data)
        }
    }

    private fun doSignApk(cipher: Cipher, entry: KeyVault.Entry, alg: String, data: ByteArray) {
        try {
            val pemBytes = KeyVault.open(cipher, entry.sealed!!)
            try {
                val pem = String(pemBytes, StandardCharsets.UTF_8)
                val key = ApkKey.parsePrivateKey(pem)
                val sig = ApkKey.sign(key, alg, data)
                fin(KsvFrame.OP_SIGN_OK, KsvFrame.OK, Tlv().put(KsvFrame.TAG_SIG, sig))
                AgentLog.add("Sign", "APK 已签名 " + data.size + "B label=" + entry.displayLabel())
            } finally {
                java.util.Arrays.fill(pemBytes, 0.toByte())
            }
        } catch (t: Throwable) {
            fail(KsvFrame.EINTERNAL, "sign failed: " + t)
        }
    }

    // ---------------------------------------------------------------- 指纹

    private fun promptAndDo(p: KeyVault.Prepared, desc: CharSequence, subtitle: CharSequence?,
                            title: CharSequence = getString(R.string.sign_title),
                            onOk: (Cipher) -> Unit) {
        if (p.alreadyAuthorized) {
            try {
                onOk(p.cipher)
            } catch (t: Throwable) {
                fail(KsvFrame.EINTERNAL, "sign failed: " + t)
            }
            return
        }
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) {
            fail(KsvFrame.EOPNOTSUPP, "API < 28 no BiometricPrompt")
            return
        }
        val can = canAuthenticate()
        if (can != BiometricManager.BIOMETRIC_SUCCESS) {
            fail(KsvFrame.EINTERNAL, "biometric unavailable: " + can)
            return
        }

        val ex = mainExecutor
        val pb = BiometricPrompt.Builder(this)
            .setTitle(title)
            .setDescription(desc)
        if (subtitle != null) pb.setSubtitle(subtitle)
        val prompt = pb
            .setNegativeButton(getString(R.string.sign_deny), ex) { _, _ ->
                fail(KsvFrame.EDENIED, "用户拒绝")
            }
            .build()

        prompt.authenticate(BiometricPrompt.CryptoObject(p.cipher), CancellationSignal(), ex,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    try {
                        val c = result.cryptoObject?.cipher
                            ?: throw IllegalStateException("no crypto object")
                        onOk(c)
                    } catch (t: Throwable) {
                        fail(KsvFrame.EINTERNAL, "sign failed: " + t)
                    }
                }

                override fun onAuthenticationError(code: Int, msg: CharSequence) {
                    // 显式取消与负按钮始终是拒绝，即使屏幕状态同时发生变化。
                    if (code == BiometricPrompt.BIOMETRIC_ERROR_USER_CANCELED || code == 13) {
                        fail(KsvFrame.EDENIED, "auth " + code + ": " + msg)
                        return
                    }
                    // 锁屏或屏幕关闭导致的其它框架错误属于可重试超时。
                    if (isDeviceLocked() || !isScreenInteractive()) {
                        fail(KsvFrame.ETIMEOUT, "设备已锁定，请解锁后重试")
                        return
                    }
                    // framework 版常量名是 BIOMETRIC_ERROR_*；负按钮(13)没导出成常量
                    val status = when (code) {
                        BiometricPrompt.BIOMETRIC_ERROR_CANCELED,
                        BiometricPrompt.BIOMETRIC_ERROR_LOCKOUT,
                        BiometricPrompt.BIOMETRIC_ERROR_LOCKOUT_PERMANENT -> KsvFrame.EDENIED
                        else -> KsvFrame.EINTERNAL
                    }
                    fail(status, "auth " + code + ": " + msg)
                }

                override fun onAuthenticationFailed() {
                    // 等用户重试
                }
            })
    }

    private fun isDeviceLocked(): Boolean {
        val keyguard = getSystemService(android.app.KeyguardManager::class.java)
        return keyguard.isKeyguardLocked || keyguard.isDeviceLocked
    }

    private fun isScreenInteractive(): Boolean {
        val power = getSystemService(android.os.PowerManager::class.java)
        return power.isInteractive
    }

    private fun canAuthenticate(): Int {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
            return BiometricManager.BIOMETRIC_SUCCESS
        }
        val bm = getSystemService(BiometricManager::class.java)
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R)
            bm.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)
        else bm.canAuthenticate()
    }

    // ---------------------------------------------------------------- SSH 身份校验

    /**
     * 用服务器 host key 验证 session-bind 里的签名，确认 hostkey 真的来自服务器。
     * Ed25519 走 BouncyCastle，RSA 走 JCA。
     */
    private fun verifyBind(hostkeyBlob: ByteArray, sessionId: ByteArray, sigBlob: ByteArray): Boolean {
        return try {
            val hr = SshAgentProtocol.Reader(hostkeyBlob, 0)
            val keyType = String(hr.string(), StandardCharsets.US_ASCII)
            val sr = SshAgentProtocol.Reader(sigBlob, 0)
            val sigAlg = String(sr.string(), StandardCharsets.US_ASCII)
            val sig = sr.string()

            if (SshAgentProtocol.ED25519 == keyType) {
                if (sigAlg != SshAgentProtocol.ED25519) return false
                val pub = hr.string()
                if (!hr.atEnd() || !sr.atEnd()) return false
                val pk = org.bouncycastle.crypto.params.Ed25519PublicKeyParameters(pub, 0)
                val ver = org.bouncycastle.crypto.signers.Ed25519Signer()
                ver.init(false, pk)
                ver.update(sessionId, 0, sessionId.size)
                ver.verifySignature(sig)
            } else if (keyType == "ssh-rsa") {
                val exp = java.math.BigInteger(1, hr.string())
                val mod = java.math.BigInteger(1, hr.string())
                if (!hr.atEnd() || !sr.atEnd()) return false
                val jca = when (sigAlg) {
                    "ssh-rsa" -> "SHA1withRSA"
                    "rsa-sha2-256" -> "SHA256withRSA"
                    "rsa-sha2-512" -> "SHA512withRSA"
                    else -> return false
                }
                val rsa = java.security.KeyFactory.getInstance("RSA")
                    .generatePublic(java.security.spec.RSAPublicKeySpec(mod, exp))
                val v = java.security.Signature.getInstance(jca)
                v.initVerify(rsa)
                v.update(sessionId)
                v.verify(sig)
            } else {
                AgentLog.add("Sign", "unsupported hostkey type: " + keyType)
                false
            }
        } catch (t: Throwable) {
            AgentLog.add("Sign", "verifyBind failed: " + t)
            false
        }
    }

    /** 服务器 host key 的 SHA256 指纹（OpenSSH 风格） */
    private fun hostFingerprint(blob: ByteArray?): String? {
        if (blob == null || blob.isEmpty()) return null
        return try {
            val d = java.security.MessageDigest.getInstance("SHA-256").digest(blob)
            "SHA256:" + Base64.getEncoder().withoutPadding().encodeToString(d)
        } catch (t: Throwable) {
            null
        }
    }

    /** 公钥 blob 的简短指纹，只用于错误信息里标识是哪把钥匙 */
    private fun shortFingerprint(blob: ByteArray): String {
        return try {
            val d = java.security.MessageDigest.getInstance("SHA-256").digest(blob)
            Base64.getEncoder().withoutPadding().encodeToString(d).take(12)
        } catch (t: Throwable) {
            blob.size.toString() + "B"
        }
    }

    // ---------------------------------------------------------------- 回帧

    /** 成功响应 */
    private fun fin(opcode: Int, status: Int, tlv: Tlv) {
        deliver(KsvFrame.encode(opcode, status, reqId, tlv.build()))
    }

    /** 失败响应：MSG 必须是单行，status 才是给程序判断的依据 */
    private fun fail(status: Int, msg: String) {
        val clean = msg.replace('\n', ' ').replace('\r', ' ')
        deliver(KsvFrame.encode(KsvFrame.OP_ERR, status, reqId,
            Tlv().putStr(KsvFrame.TAG_MSG, clean).build()))
    }

    /** 一个请求只回一帧：负按钮和 onAuthenticationError 可能都会触发 */
    private val sent = java.util.concurrent.atomic.AtomicBoolean(false)

    @Volatile private var pendingResponse: ByteArray? = null

    /** 保存唯一响应并结束 Activity；socket 回传只在最终 onDestroy 后启动。 */
    private fun deliver(bytes: ByteArray) {
        if (!sent.compareAndSet(false, true)) return
        pendingResponse = bytes
        finish()
    }

    override fun onDestroy() {
        super.onDestroy()
        // 配置变更会销毁旧实例并重建请求；只在真正 finish 的实例回传。
        if (!isFinishing) return
        val bytes = pendingResponse ?: return
        pendingResponse = null
        val path = sockPath
        android.os.Handler(android.os.Looper.getMainLooper()).post {
            Thread({
                if (path.isNullOrEmpty()) {
                    AgentLog.add("Sign", "无回传 socket，结果丢弃")
                } else {
                    sendViaSocket(path, bytes)
                }
            }, "sign-reply").apply { isDaemon = true }.start()
        }
    }

    /**
     * 通过 agent 的临时 unix socket 回传，并用 SO_PEERCRED 校验对端 uid == 0。
     * agent 是 root 进程，恶意 App 自己 am start 只能给出自己的 socket，uid 对不上，签名不会送出去。
     */
    private fun sendViaSocket(path: String, bytes: ByteArray) {
        try {
            val s = android.net.LocalSocket()
            val addr = if (path.startsWith("@")) {
                android.net.LocalSocketAddress(path.substring(1),
                    android.net.LocalSocketAddress.Namespace.ABSTRACT)
            } else {
                android.net.LocalSocketAddress(path,
                    android.net.LocalSocketAddress.Namespace.FILESYSTEM)
            }
            s.connect(addr)
            val uid = try {
                s.peerCredentials.uid
            } catch (t: Throwable) {
                -1
            }
            if (uid != 0) {
                AgentLog.add("Sign", "拒绝回传：socket 对端 uid=" + uid)
                s.close()
                return
            }
            s.outputStream.write(bytes)
            s.outputStream.flush()
            s.close()
        } catch (t: Throwable) {
            AgentLog.add("Sign", "sock 回传失败: " + t)
        }
    }
}
