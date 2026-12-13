package com.dsh.keystore

import android.content.Context
import android.content.SharedPreferences
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.util.Base64
import org.json.JSONObject
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Collections
import java.util.concurrent.locks.ReentrantReadWriteLock
import kotlin.concurrent.read
import kotlin.concurrent.write
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * 统一密钥保险箱：SSH 与 APK 签名共用一套存储、一套解封流程、一套指纹授权。
 *
 *   KEK 有两代：
 *     ssh_kek_aes256  旧代，per-use 指纹，开了 setInvalidatedByBiometricEnrollment(true)，
 *                     用户新增指纹后整把 KEK 直接作废（老版本的坑，只能重建）。
 *     vault_kek_v3    当代，per-use 指纹，但显式 setInvalidatedByBiometricEnrollment(false)，
 *                     优先 StrongBox，拿不到就回退 TEE。
 *
 *   每条记录 = { id, type, label, sigAlg, pubLine, pubBlob, cert, iv, ct, kek }
 *     type=ssh 时 pubLine 是 authorized_keys 那一行
 *     type=apk 时 cert 是 X.509 证书链（DER 的 Base64，多张用换行分隔），sigAlg 是签名算法
 *     ct = AES-GCM(明文私钥)，只有指纹通过、TEE 放行后才能解出来
 *
 * 设计原则：私钥只进不出。本类不提供任何"导出明文"的入口，
 *          解封只发生在签名瞬间，用完立即在调用方清零。
 */
object KeyVault {

    const val TYPE_SSH = "ssh"
    const val TYPE_APK = "apk"

    const val KEK_LEGACY = "ssh_kek_aes256"
    const val KEK_CURRENT = "vault_kek_v3"

    private const val TRANSFORM = "AES/GCM/NoPadding"
    private const val PREF = "keys"
    private const val KEY_ENTRIES = "key_entries"
    private const val ENTRY_PREFIX = "entry_"
    private const val STORAGE_VERSION_KEY = "vault_storage_version"
    private const val STORAGE_VERSION = 2
    private val storageLock = ReentrantReadWriteLock()
    // commit(false) may already have changed the in-memory marker. Fail closed until reset/restart.
    private var storageCommitFailed = false
    private const val LEGACY_BLOB = "sealed_blob"
    private const val LEGACY_PUB = "pub_line"
    private const val LEGACY_PUB_BLOB = "pub_blob"

    // ------------------------------------------------------------ 一条密钥

    class Entry {
        @JvmField var id: String = ""
        @JvmField var type: String = TYPE_SSH
        @JvmField var label: String = ""
        @JvmField var sigAlg: String = ""
        @JvmField var pubLine: String = ""
        @JvmField var pubBlobB64: String = ""
        /** APK 证书链：每张证书 DER 的 Base64，一行一张 */
        @JvmField var certB64: String = ""
        @JvmField var sealed: Sealed? = null
        /** 密封用的 KEK 别名 */
        @JvmField var kek: String = KEK_CURRENT

        fun isApk(): Boolean = type == TYPE_APK

        /** SSH 公钥 blob 原始字节（agent 协议里就是这串）；APK 返回空数组 */
        fun pubBlob(): ByteArray = if (pubBlobB64.isEmpty()) ByteArray(0) else unb64(pubBlobB64)

        /** 首张证书 DER；APK 条目才有 */
        fun certDer(): ByteArray? {
            if (certB64.isEmpty()) return null
            return try { unb64(certB64.split("\n")[0]) } catch (t: Throwable) { null }
        }

        /**
         * 界面展示用的指纹，不参与匹配。
         * SSH 用 OpenSSH 的 SHA256:base64（无 padding），能和 ssh-keygen -lf 对上；
         * APK 用 apksigner --print-certs 那种小写 hex，能和发布流程里看到的对上。
         */
        fun fingerprint(): String = try {
            val bytes = if (isApk()) (certDer() ?: ByteArray(0)) else pubBlob()
            val d = MessageDigest.getInstance("SHA-256").digest(bytes)
            if (isApk()) {
                hexLower(d)
            } else {
                "SHA256:" + Base64.encodeToString(d, Base64.NO_WRAP or Base64.NO_PADDING)
            }
        } catch (t: Throwable) {
            "?"
        }

        private fun hexLower(b: ByteArray): String {
            val hex = "0123456789abcdef"
            val sb = StringBuilder(b.size * 2)
            for (x in b) {
                val v = x.toInt() and 0xFF
                sb.append(hex[v ushr 4])
                sb.append(hex[v and 0xF])
            }
            return sb.toString()
        }

        fun displayLabel(): String = if (label.isEmpty()) id else label
    }

    // ------------------------------------------------------------ 密文本体

    class Sealed(val iv: ByteArray, val ciphertext: ByteArray) {
        fun totalBytes(): Int = iv.size + ciphertext.size
    }

    // ------------------------------------------------------------ KEK

    class KekInfo {
        @JvmField var created = false
        @JvmField var generateMs = 0L
        @JvmField var securityLevel = "?"
        @JvmField var insideSecureHardware = false
        @JvmField var strongBoxBacked = false
        @JvmField var userAuthRequired = false
        @JvmField var authDurationSeconds = -999
        @JvmField var authType = -1
        @JvmField var authEnforcedByHw = false
        @JvmField var algorithm = "?"
        @JvmField var keySize = -1

        fun describe(): String = algorithm + " " + keySize + "bit | level=" + securityLevel +
                " | hw=" + insideSecureHardware + " | strongbox=" + strongBoxBacked +
                " | authRequired=" + userAuthRequired + " | authDur=" + authDurationSeconds +
                " | authType=0x" + Integer.toHexString(authType) +
                " | authHwEnforced=" + authEnforcedByHw +
                " | " + (if (created) "新生成" else "复用") + " | gen=" + generateMs + "ms"
    }

    @JvmStatic
    fun kekExists(alias: String): Boolean = try {
        store().containsAlias(alias)
    } catch (t: Throwable) {
        false
    }

    /**
     * 确保 KEK 存在：优先 StrongBox，失败回退普通 TEE。
     * 所有 KEK 都是 per-use 指纹（每次加解密都要现场认证）。
     */
    @JvmStatic
    fun ensureKek(alias: String, preferStrongBox: Boolean): KekInfo {
        val t0 = System.nanoTime()
        var ks = store()
        val info = KekInfo()
        if (!ks.containsAlias(alias)) {
            var ok = false
            if (preferStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                try {
                    generateKek(alias, true)
                    ok = true
                } catch (t: Throwable) {
                    AgentLog.add("KEK", "StrongBox 生成失败，回退 TEE: " + t)
                }
            }
            if (!ok) generateKek(alias, false)
            info.created = true
            ks = store()
        }
        info.generateMs = (System.nanoTime() - t0) / 1_000_000L

        val kek = ks.getKey(alias, null) as? SecretKey
        if (kek != null) {
            val ki = javax.crypto.SecretKeyFactory.getInstance("AES", "AndroidKeyStore")
                .getKeySpec(kek, KeyInfo::class.java) as KeyInfo
            info.insideSecureHardware = ki.isInsideSecureHardware
            info.userAuthRequired = ki.isUserAuthenticationRequired
            info.authDurationSeconds = ki.userAuthenticationValidityDurationSeconds
            info.authType = ki.userAuthenticationType
            info.authEnforcedByHw = ki.isUserAuthenticationRequirementEnforcedBySecureHardware
            val sb = reflectBool(ki, "isStrongBoxBacked")
            info.strongBoxBacked = sb != null && sb
            info.securityLevel = securityLevel(ki)
            info.algorithm = kek.algorithm
            info.keySize = ki.keySize
        }
        return info
    }

    private fun generateKek(alias: String, strongBox: Boolean) {
        val kg = javax.crypto.KeyGenerator.getInstance("AES", "AndroidKeyStore")
        val b = KeyGenParameterSpec.Builder(alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)

        // per-use：不产生授权缓存，每次加解密都必须现场指纹（只能配合 CryptoObject）
        b.setUserAuthenticationRequired(true)
        b.setUserAuthenticationValidityDurationSeconds(-1)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            b.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            // 默认 true 会在"新增指纹"时把整把 KEK 作废——老版本就是被这个坑掉的，显式关掉
            b.setInvalidatedByBiometricEnrollment(false)
        }
        if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            b.setIsStrongBoxBacked(true)
        }
        kg.init(b.build())
        kg.generateKey()
    }

    private fun reflectBool(o: Any, m: String): Boolean? = try {
        o.javaClass.getMethod(m).invoke(o) as? Boolean
    } catch (t: Throwable) {
        null
    }

    private fun reflectInt(o: Any, m: String): Int? = try {
        o.javaClass.getMethod(m).invoke(o) as? Int
    } catch (t: Throwable) {
        null
    }

    private fun securityLevel(ki: KeyInfo): String {
        val lvl = reflectInt(ki, "getSecurityLevel")   // SOFTWARE=0 TEE=1 STRONGBOX=2
        if (lvl == null) return if (ki.isInsideSecureHardware) "TEE(hw)" else "SOFTWARE"
        return when (lvl) {
            2 -> "STRONGBOX"
            1 -> "TEE"
            0 -> "SOFTWARE"
            else -> "UNKNOWN(" + lvl + ")"
        }
    }

    private fun store(): KeyStore {
        val ks = KeyStore.getInstance("AndroidKeyStore")
        ks.load(null)
        return ks
    }

    @JvmStatic
    fun deleteAllKeys() {
        val ks = store()
        if (ks.containsAlias(KEK_LEGACY)) ks.deleteEntry(KEK_LEGACY)
        if (ks.containsAlias(KEK_CURRENT)) ks.deleteEntry(KEK_CURRENT)
    }

    // ------------------------------------------------------------ 加密 / 解密（必须指纹）

    class Prepared(val cipher: Cipher, val alreadyAuthorized: Boolean, val iv: ByteArray?)

    /**
     * 准备加密 Cipher。KEK 绑定认证时 init 会抛 UserNotAuthenticatedException，
     * 该 Cipher 已持有 keystore 句柄，交给 BiometricPrompt.CryptoObject，
     * 认证通过后即可 doFinal（授权在框架/TEE 内完成，App 拿不到密钥）。
     */
    @JvmStatic
    fun prepareSeal(alias: String): Prepared {
        val kek = store().getKey(alias, null) as? SecretKey
            ?: throw IllegalStateException("KEK 不存在: " + alias)
        val needAuth = needsAuth(kek)
        val c = Cipher.getInstance(TRANSFORM)
        try {
            // randomizedEncryptionRequired 的 Keystore 密钥禁止调用方自带 IV
            c.init(Cipher.ENCRYPT_MODE, kek)
        } catch (e: android.security.keystore.UserNotAuthenticatedException) {
            // 统一交给 CryptoObject 流程
        }
        return Prepared(c, !needAuth, null)
    }

    @JvmStatic
    fun seal(cipher: Cipher, plain: ByteArray): Sealed {
        val ct = cipher.doFinal(plain)
        return Sealed(cipher.iv, ct)
    }

    @JvmStatic
    fun prepareOpen(s: Sealed, alias: String): Prepared {
        val kek = store().getKey(alias, null) as? SecretKey
            ?: throw IllegalStateException("KEK 不存在: " + alias)
        val needAuth = needsAuth(kek)
        val c = Cipher.getInstance(TRANSFORM)
        try {
            c.init(Cipher.DECRYPT_MODE, kek, GCMParameterSpec(128, s.iv))
        } catch (e: android.security.keystore.UserNotAuthenticatedException) {
            // 同上：交给 CryptoObject 认证流程
        } catch (e: KeyPermanentlyInvalidatedException) {
            throw e
        }
        return Prepared(c, !needAuth, s.iv)
    }

    @JvmStatic
    fun needsAuth(kek: SecretKey): Boolean = try {
        val ki = javax.crypto.SecretKeyFactory.getInstance("AES", "AndroidKeyStore")
            .getKeySpec(kek, KeyInfo::class.java) as KeyInfo
        ki.isUserAuthenticationRequired
    } catch (t: Throwable) {
        true   // 判断不了就按需要认证处理
    }

    @JvmStatic
    fun open(cipher: Cipher, s: Sealed): ByteArray = cipher.doFinal(s.ciphertext)

    // ------------------------------------------------------------ 多密钥持久化

    @JvmStatic
    fun listEntries(ctx: Context): List<Entry> {
        return withStorage(ctx) { p ->
            // SharedPreferences returns a snapshot; never read/modify/write a shared index.
            val snapshot = p.all
            snapshot.entries.mapNotNull { (key, value) ->
                if (key.startsWith(ENTRY_PREFIX)) readEntry(key, value) else null
            }
        }
    }

    @JvmStatic
    fun addEntry(ctx: Context, e: Entry): String {
        return withStorage(ctx) { p ->
            // An Entry may be submitted from more than one thread before it has an id.
            synchronized(e) {
                if (e.id.isEmpty()) e.id = newId()
                val raw = entryJson(e).toString()
                check(p.edit().putString(ENTRY_PREFIX + e.id, raw).commit()) {
                    "保存密钥元数据失败"
                }
                e.id
            }
        }
    }

    @JvmStatic
    fun removeEntry(ctx: Context, id: String) {
        withStorage(ctx) { p ->
            check(p.edit().remove(ENTRY_PREFIX + id).commit()) { "删除密钥元数据失败" }
        }
    }

    /** 按公钥 blob 精确查找（SSH：agent 收到 SIGN_REQUEST 时用） */
    @JvmStatic
    fun findByBlob(ctx: Context, blob: ByteArray): Entry? {
        val want = b64(blob)
        return listEntries(ctx).firstOrNull { it.type == TYPE_SSH && it.pubBlobB64 == want }
    }

    @JvmStatic
    fun findById(ctx: Context, id: String): Entry? {
        return withStorage(ctx) { p ->
            val key = ENTRY_PREFIX + id
            try {
                readEntry(key, p.getString(key, null))
            } catch (e: ClassCastException) {
                AgentLog.add("Vault", "忽略损坏条目: " + key)
                null
            }
        }
    }

    /** 按 label 查找（APK 签名：PC 端指名用哪把证书） */
    @JvmStatic
    fun findByLabel(ctx: Context, label: String): Entry? =
        listEntries(ctx).firstOrNull { it.label == label }

    @JvmStatic
    fun isEmpty(ctx: Context): Boolean = listEntries(ctx).isEmpty()

    private fun entryJson(e: Entry): JSONObject {
        val s = requireNotNull(e.sealed) { "密钥缺少密文" }
        require(e.id.isNotEmpty()) { "密钥缺少 id" }
        return JSONObject().apply {
            put("id", e.id)
            put("type", e.type)
            put("label", e.label)
            put("sigAlg", e.sigAlg)
            put("pubLine", e.pubLine)
            put("pubBlob", e.pubBlobB64)
            put("cert", e.certB64)
            put("kek", e.kek)
            put("iv", b64(s.iv))
            put("ct", b64(s.ciphertext))
        }
    }

    private fun parseEntry(o: JSONObject): Entry = Entry().apply {
        id = o.getString("id")
        require(id.isNotEmpty()) { "密钥缺少 id" }
        type = o.optString("type", TYPE_SSH)
        label = o.optString("label", o.optString("comment", ""))
        sigAlg = o.optString("sigAlg", if (type == TYPE_SSH) "ssh-ed25519" else "")
        pubLine = o.optString("pubLine", "")
        pubBlobB64 = o.optString("pubBlob", "")
        certB64 = o.optString("cert", "")
        kek = o.optString("kek", KEK_LEGACY)
        val iv = unb64(o.getString("iv"))
        val ct = unb64(o.getString("ct"))
        require(iv.isNotEmpty() && ct.isNotEmpty()) { "密钥缺少密文" }
        sealed = Sealed(iv, ct)
    }

    private fun readEntry(key: String, raw: Any?): Entry? {
        if (raw == null) return null
        return try {
            require(raw is String) { "条目不是字符串" }
            parseEntry(JSONObject(raw)).also {
                require(key == ENTRY_PREFIX + it.id) { "条目 id 不匹配" }
            }
        } catch (e: Exception) {
            // Leave the corrupt record untouched, without hiding other independent keys.
            AgentLog.add("Vault", "忽略损坏条目: " + key)
            null
        }
    }

    private inline fun <T> withStorage(ctx: Context, action: (SharedPreferences) -> T): T {
        ensureStorage(ctx)
        return storageLock.read {
            val p = prefs(ctx)
            // A failed clearAll may have interleaved after ensureStorage returned.
            check(!storageCommitFailed) { "密钥存储上次提交失败，请重启后重试或清空保险箱" }
            action(p)
        }
    }

    /** Initialize the independent-entry format; old records are left untouched for re-import. */
    private fun ensureStorage(ctx: Context) {
        val p = prefs(ctx)
        if (storageLock.read {
            check(!storageCommitFailed) { "密钥存储上次提交失败，请重启后重试或清空保险箱" }
            p.getInt(STORAGE_VERSION_KEY, 0) == STORAGE_VERSION
        }) return
        storageLock.write {
            check(!storageCommitFailed) { "密钥存储上次提交失败，请重启后重试或清空保险箱" }
            if (p.getInt(STORAGE_VERSION_KEY, 0) == STORAGE_VERSION) return@write
            storageCommitFailed = true
            check(p.edit().putInt(STORAGE_VERSION_KEY, STORAGE_VERSION).commit()) {
                "密钥存储版本提交失败"
            }
            storageCommitFailed = false
        }
    }

    @JvmStatic
    fun clearAll(ctx: Context) {
        // Also remove unused old-format fields when the user explicitly clears the vault.
        storageLock.write {
            val p = prefs(ctx)
            val editor = p.edit()
            for (key in p.all.keys) if (key.startsWith(ENTRY_PREFIX)) editor.remove(key)
            storageCommitFailed = true
            check(editor.remove(KEY_ENTRIES).remove(LEGACY_BLOB).remove(LEGACY_PUB)
                .remove(LEGACY_PUB_BLOB).putInt(STORAGE_VERSION_KEY, STORAGE_VERSION)
                .commit()) { "清空密钥元数据失败" }
            storageCommitFailed = false
        }
    }

    @JvmStatic
    fun commentOf(pubLine: String): String {
        val parts = pubLine.trim().split(Regex("\\s+"))
        return if (parts.size >= 3) parts[2] else ""
    }

    private fun newId(): String {
        val r = ByteArray(8)
        SecureRandom().nextBytes(r)
        val sb = StringBuilder()
        for (b in r) sb.append(String.format("%02x", b))
        return sb.toString()
    }

    private fun prefs(ctx: Context) = ctx.getSharedPreferences(PREF, Context.MODE_PRIVATE)

    // ------------------------------------------------------------ 工具

    @JvmStatic
    fun aliases(): List<String> {
        val ks = store()
        val out = ArrayList<String>()
        for (name in ks.aliases()) out.add(name)
        Collections.sort(out)
        return out
    }

    @JvmStatic
    fun sha256Hex(data: ByteArray): String {
        val d = MessageDigest.getInstance("SHA-256").digest(data)
        val sb = StringBuilder(d.size * 2)
        for (b in d) sb.append(String.format("%02x", b))
        return sb.toString()
    }

    @JvmStatic
    fun b64(b: ByteArray): String = Base64.encodeToString(b, Base64.NO_WRAP)

    @JvmStatic
    fun unb64(s: String): ByteArray = Base64.decode(s, Base64.NO_WRAP)
}
