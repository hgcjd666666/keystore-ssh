package com.dsh.keystore

import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.hardware.biometrics.BiometricPrompt
import android.os.Build
import android.os.Bundle
import android.os.CancellationSignal
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.FileDownload
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.Terminal
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Card
import androidx.compose.material3.CenterAlignedTopAppBar
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import java.security.SecureRandom
import javax.crypto.Cipher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import kotlin.coroutines.resume

/**
 * 密钥管理界面。
 *
 * 这个 App 是「空壳」：只负责 Keystore 里的私钥和指纹授权，不跑网络服务。
 * TCP agent 在 root 侧（app_process / C），它用 am start 拉起 SignActivity 来签名。
 *
 *   · 密钥页：列表 / 生成 / 导入 / 删除 / 复制公钥
 *   · 日志页：签名与错误记录
 */
class MainActivity : ComponentActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            KeystoreSSHTheme {
                App(activity = this)
            }
        }
    }
}

data class KeyVm(
    val id: String,
    val comment: String,
    val fingerprint: String,
    val pubLine: String,
    val type: String = KeyVault.TYPE_SSH,
)

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun App(activity: Activity) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()

    var tab by rememberSaveable { mutableIntStateOf(0) }
    var keys by remember { mutableStateOf<List<KeyVm>>(emptyList()) }
    var logs by remember { mutableStateOf<List<String>>(emptyList()) }
    var busy by remember { mutableStateOf(false) }

    /**
     * 密钥列表只在增删后刷新，不进每秒轮询：listEntries 会重新解析整个 JSON，
     * 并对每个条目把私钥密文 base64 解一遍、再算一次 SHA-256 指纹，纯属白烧。
     */
    suspend fun reloadKeys() {
        val app = ctx.applicationContext
        val list = withContext(Dispatchers.IO) {
            KeyVault.listEntries(app).map {
                KeyVm(it.id, it.label, it.fingerprint(), it.pubLine, it.type)
            }
        }
        keys = list
    }

    LaunchedEffect(Unit) {
        try {
            reloadKeys()
        } catch (t: Throwable) {
            AgentLog.add("UI", "读取密钥失败: $t")
        }
        while (isActive) {
            // 只轮询日志：环形缓冲最多 800 条字符串，拷贝一下很便宜
            logs = AgentLog.snapshot()
            delay(1000)
        }
    }

    fun toast(s: String) = Toast.makeText(activity, s, Toast.LENGTH_SHORT).show()

    fun copyPublic(key: KeyVm) {
        val cm = activity.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        if (key.type == KeyVault.TYPE_APK) {
            // APK 条目没有公钥行，hex 指纹最有用（和 apksigner --print-certs 一致）
            cm.setPrimaryClip(ClipData.newPlainText("cert fingerprint", key.fingerprint))
            toast("指纹已复制")
        } else {
            cm.setPrimaryClip(ClipData.newPlainText("ssh public key", key.pubLine))
            toast(activity.getString(R.string.toast_pub_copied))
        }
    }

    fun generate(comment: String) {
        scope.launch {
            busy = true
            try {
                val res = withContext(Dispatchers.IO) {
                    KeyVault.ensureKek(KeyVault.KEK_CURRENT, true)
                    SshKeyGen.generate(comment, SecureRandom())
                }
                val pubBlob = KeyVault.unb64(res.publicLine.split(" ")[1])
                val ok = saveKey(activity, res.privatePem, res.publicLine, pubBlob, comment)
                AgentLog.add("UI", if (ok) "已生成 $comment (${res.algo})" else "生成取消")
                if (ok) toast(activity.getString(R.string.toast_saved, comment))
                if (ok) reloadKeys()
            } catch (t: Throwable) {
                AgentLog.add("UI", "generate failed: $t")
                toast(activity.getString(R.string.toast_generate_failed, t.message))
            } finally {
                busy = false
            }
        }
    }

    fun import(pem: String) {
        scope.launch {
            busy = true
            try {
                val parsed = withContext(Dispatchers.IO) {
                    val seed = OpenSshKey.parseEd25519Seed(pem)
                    try {
                        val blob = OpenSshKey.parsePublicBlob(pem)
                        if (!OpenSshKey.verifySeedMatchesBlob(seed, blob)) {
                            throw IllegalArgumentException("私钥与公钥段不匹配")
                        }
                        val c = OpenSshKey.parseComment(pem).ifEmpty { "imported" }
                        Triple(blob, c, "ssh-ed25519 ${KeyVault.b64(blob)} $c")
                    } finally {
                        java.util.Arrays.fill(seed, 0)
                    }
                }
                val (blob, comment, pubLine) = parsed
                val exists = withContext(Dispatchers.IO) { KeyVault.findByBlob(ctx, blob) != null }
                if (exists) {
                    AgentLog.add("UI", "导入跳过：公钥已存在")
                    toast(activity.getString(R.string.toast_import_exists))
                    return@launch
                }
                val ok = saveKey(activity, pem, pubLine, blob, comment)
                AgentLog.add("UI", if (ok) "已导入 $comment" else "导入取消")
                if (ok) toast(activity.getString(R.string.toast_imported, comment))
                if (ok) reloadKeys()
            } catch (t: Throwable) {
                AgentLog.add("UI", "import failed: $t")
                toast(activity.getString(R.string.toast_import_failed, t.message))
            } finally {
                busy = false
            }
        }
    }

    fun importApk(keyText: String, certText: String) {
        scope.launch {
            busy = true
            try {
                val info = withContext(Dispatchers.IO) {
                    val key = ApkKey.parsePrivateKey(decodePasted(keyText))
                    val chain = ApkKey.parseChain(decodePasted(certText))
                    if (chain.isEmpty()) throw IllegalArgumentException("证书链为空")
                    val algCheck = ApkKey.sigAlgFor(key)
                    val probe = ByteArray(32).also { java.security.SecureRandom().nextBytes(it) }
                    if (!ApkKey.verify(chain[0].publicKey, algCheck, probe, ApkKey.sign(key, algCheck, probe))) {
                        throw IllegalArgumentException("私钥与证书不匹配")
                    }
                    val der = key.encoded ?: throw IllegalArgumentException("私钥不支持 PKCS#8 编码")
                    val pem = try {
                        "-----BEGIN PRIVATE KEY-----\n" +
                            java.util.Base64.getEncoder().encodeToString(der) +
                            "\n-----END PRIVATE KEY-----\n"
                    } finally {
                        java.util.Arrays.fill(der, 0)
                    }
                    Triple(pem, ApkKey.subjectOf(chain[0]), Pair(ApkKey.sigAlgFor(key), chain))
                }
                val keyPem = info.first
                val label = info.second
                val alg = info.third.first
                val chain = info.third.second
                val ok = saveApkKey(activity, keyPem, label, alg, chain)
                AgentLog.add("UI", if (ok) "已导入 APK 证书 $label ($alg)" else "导入取消")
                if (ok) toast("已保存 APK 证书: $label")
                if (ok) reloadKeys()
            } catch (t: Throwable) {
                AgentLog.add("UI", "import apk failed: $t")
                toast("导入失败: " + t.message)
            } finally {
                busy = false
            }
        }
    }

    fun delete(key: KeyVm) {
        scope.launch {
            withContext(Dispatchers.IO) { KeyVault.removeEntry(ctx, key.id) }
            AgentLog.add("UI", "已删除 ${key.comment.ifEmpty { key.id }}")
            toast(activity.getString(R.string.toast_deleted))
            reloadKeys()
        }
    }

    Scaffold(
        topBar = {
            CenterAlignedTopAppBar(
                title = { Text(stringResource(R.string.app_name), fontWeight = FontWeight.SemiBold) }
            )
        },
        bottomBar = {
            NavigationBar {
                NavigationBarItem(
                    selected = tab == 0,
                    onClick = { tab = 0 },
                    icon = { Icon(Icons.Filled.Key, null) },
                    label = { Text(stringResource(R.string.tab_keys)) },
                )
                NavigationBarItem(
                    selected = tab == 1,
                    onClick = { tab = 1 },
                    icon = { Icon(Icons.Filled.Terminal, null) },
                    label = { Text(stringResource(R.string.tab_logs)) },
                )
            }
        },
    ) { padding ->
        when (tab) {
            0 -> KeysScreen(
                modifier = Modifier.padding(padding),
                keys = keys,
                busy = busy,
                onGenerate = ::generate,
                onImport = ::import,
                onImportApk = ::importApk,
                onCopy = ::copyPublic,
                onDelete = ::delete,
            )
            else -> LogsScreen(modifier = Modifier.padding(padding), logs = logs)
        }
    }
}

// ---------------------------------------------------------------- 密钥页

@Composable
private fun KeysScreen(
    modifier: Modifier,
    keys: List<KeyVm>,
    busy: Boolean,
    onGenerate: (String) -> Unit,
    onImport: (String) -> Unit,
    onImportApk: (String, String) -> Unit,
    onCopy: (KeyVm) -> Unit,
    onDelete: (KeyVm) -> Unit,
) {
    var showGen by remember { mutableStateOf(false) }
    var showImp by remember { mutableStateOf(false) }
    var showImpApk by remember { mutableStateOf(false) }
    var pendingDelete by remember { mutableStateOf<KeyVm?>(null) }

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(18.dp)) {
                    Text(
                        stringResource(R.string.keys_hint_1),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Spacer(Modifier.height(4.dp))
                    Text(
                        stringResource(R.string.keys_hint_2),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }

        item {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilledTonalButton(
                    onClick = { showGen = true },
                    enabled = !busy,
                    modifier = Modifier.weight(1f),
                ) {
                    Icon(Icons.Filled.Add, null, Modifier.size(18.dp))
                    Spacer(Modifier.width(6.dp))
                    Text(stringResource(R.string.action_generate))
                }
                FilledTonalButton(
                    onClick = { showImp = true },
                    enabled = !busy,
                    modifier = Modifier.weight(1f),
                ) {
                    Icon(Icons.Filled.FileDownload, null, Modifier.size(18.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("导入私钥")
                }
                FilledTonalButton(
                    onClick = { showImpApk = true },
                    enabled = !busy,
                    modifier = Modifier.weight(1f),
                ) {
                    Icon(Icons.Filled.Key, null, Modifier.size(18.dp))
                    Spacer(Modifier.width(6.dp))
                    Text("APK 证书")
                }
            }
        }

        if (keys.isEmpty()) {
            item {
                Card(Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(20.dp)) {
                        Text(stringResource(R.string.keys_empty_title), style = MaterialTheme.typography.titleMedium)
                        Spacer(Modifier.height(4.dp))
                        Text(
                            stringResource(R.string.keys_empty_hint),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }
        }

        items(keys, key = { it.id }) { key ->
            KeyCard(key = key, onCopy = { onCopy(key) }, onDelete = { pendingDelete = key })
        }

        item { Spacer(Modifier.height(24.dp)) }
    }

    if (showGen) {
        GenerateDialog({ showGen = false }) { c -> showGen = false; onGenerate(c) }
    }
    if (showImp) {
        ImportDialog({ showImp = false }) { pem -> showImp = false; onImport(pem) }
    }
    if (showImpApk) {
        ImportApkDialog({ showImpApk = false }) { k, c -> showImpApk = false; onImportApk(k, c) }
    }
    pendingDelete?.let { k ->
        AlertDialog(
            onDismissRequest = { pendingDelete = null },
            title = { Text(stringResource(R.string.dialog_delete_title, k.comment.ifEmpty { k.id })) },
            text = { Text(stringResource(R.string.dialog_delete_message)) },
            confirmButton = {
                TextButton(onClick = { pendingDelete = null; onDelete(k) }) { Text("删除") }
            },
            dismissButton = { TextButton(onClick = { pendingDelete = null }) { Text(stringResource(R.string.action_cancel)) } },
        )
    }
}

@Composable
private fun KeyCard(key: KeyVm, onCopy: () -> Unit, onDelete: () -> Unit) {
    val noComment = stringResource(R.string.no_comment)
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(18.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Filled.Key, null, Modifier.size(20.dp),
                    tint = MaterialTheme.colorScheme.primary)
                Spacer(Modifier.width(8.dp))
                Text(
                    key.comment.ifEmpty { noComment },
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                )
            }
            Spacer(Modifier.height(6.dp))
            Text(
                key.fingerprint,
                fontSize = 12.sp,
                fontFamily = FontFamily.Monospace,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            // SSH 这里显示公钥行（可选中复制）；APK 的指纹上面已经有一行，不再重复
            if (key.type != KeyVault.TYPE_APK) {
                Spacer(Modifier.height(4.dp))
                SelectionContainer {
                    Text(
                        key.pubLine,
                        fontSize = 10.sp,
                        fontFamily = FontFamily.Monospace,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
            Spacer(Modifier.height(6.dp))
            Row {
                TextButton(onClick = onCopy) {
                    Icon(Icons.Filled.ContentCopy, null, Modifier.size(16.dp))
                    Spacer(Modifier.width(4.dp))
                    Text(
                        if (key.type == KeyVault.TYPE_APK) "复制指纹"
                        else stringResource(R.string.action_copy_pub)
                    )
                }
                TextButton(onClick = onDelete) {
                    Icon(Icons.Filled.Delete, null, Modifier.size(16.dp),
                        tint = MaterialTheme.colorScheme.error)
                    Spacer(Modifier.width(4.dp))
                    Text(stringResource(R.string.action_delete), color = MaterialTheme.colorScheme.error)
                }
            }
        }
    }
}

// ---------------------------------------------------------------- 日志页

@Composable
private fun LogsScreen(modifier: Modifier, logs: List<String>) {
    val listState = rememberLazyListState()
    LaunchedEffect(logs.size) {
        if (logs.isNotEmpty()) listState.animateScrollToItem(logs.lastIndex)
    }
    if (logs.isEmpty()) {
        Column(
            modifier.fillMaxSize(),
            verticalArrangement = Arrangement.Center,
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Text(stringResource(R.string.logs_empty), color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        return
    }
    LazyColumn(
        state = listState,
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(2.dp),
    ) {
        items(logs) { line ->
            SelectionContainer {
                Text(
                    line,
                    fontSize = 11.sp,
                    fontFamily = FontFamily.Monospace,
                    lineHeight = 15.sp,
                )
            }
        }
    }
}

// ---------------------------------------------------------------- 对话框

@Composable
private fun GenerateDialog(onDismiss: () -> Unit, onConfirm: (String) -> Unit) {
    var comment by remember { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.dialog_generate_title)) },
        text = {
            Column {
                Text(
                    stringResource(R.string.dialog_generate_hint),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Spacer(Modifier.height(12.dp))
                OutlinedTextField(
                    value = comment,
                    onValueChange = { comment = it },
                    label = { Text(stringResource(R.string.label_comment)) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        },
        confirmButton = {
            TextButton(onClick = { onConfirm(comment.trim().ifEmpty { "android" }) }) { Text(stringResource(R.string.action_generate_btn)) }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text(stringResource(R.string.action_cancel)) } },
    )
}

@Composable
private fun ImportDialog(onDismiss: () -> Unit, onConfirm: (String) -> Unit) {
    var pem by remember { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.dialog_import_title)) },
        text = {
            Column {
                Text(
                    stringResource(R.string.dialog_import_hint),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Spacer(Modifier.height(12.dp))
                OutlinedTextField(
                    value = pem,
                    onValueChange = { pem = it },
                    label = { Text(stringResource(R.string.label_pem)) },
                    textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                    minLines = 6,
                    maxLines = 12,
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        },
        confirmButton = { TextButton(onClick = { onConfirm(pem.trim()) }) { Text(stringResource(R.string.action_import_btn)) } },
        dismissButton = { TextButton(onClick = onDismiss) { Text(stringResource(R.string.action_cancel)) } },
    )
}

// ---------------------------------------------------------------- APK 证书

@Composable
private fun ImportApkDialog(onDismiss: () -> Unit, onConfirm: (String, String) -> Unit) {
    var keyPem by remember { mutableStateOf("") }
    var certPem by remember { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("导入 APK 签名证书") },
        text = {
            Column {
                Text(
                    "私钥粘 PKCS#8（PEM 或裸 base64 都行），证书粘 X.509（PEM 或 base64），可带证书链",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(
                    value = keyPem,
                    onValueChange = { keyPem = it },
                    label = { Text("私钥 (PKCS#8 / base64)") },
                    textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                    minLines = 3,
                    maxLines = 6,
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(
                    value = certPem,
                    onValueChange = { certPem = it },
                    label = { Text("证书链 (PEM / base64)") },
                    textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                    minLines = 3,
                    maxLines = 6,
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        },
        confirmButton = { TextButton(onClick = { onConfirm(keyPem.trim(), certPem.trim()) }) { Text("导入") } },
        dismissButton = { TextButton(onClick = onDismiss) { Text("取消") } },
    )
}

/**
 * 粘贴内容可能是 PEM（带 BEGIN 头），也可能是裸 base64（platform.pk8 常见形式）。
 * PEM 原样返回字节，裸 base64 解成 DER。
 */
private fun decodePasted(text: String): ByteArray {
    val t = text.trim()
    if (t.isEmpty()) throw IllegalArgumentException("内容为空")
    if (t.contains("-----BEGIN")) return t.toByteArray(Charsets.UTF_8)
    return java.util.Base64.getDecoder().decode(t.replace(Regex("\\s"), ""))
}

// ---------------------------------------------------------------- 工具

/** 指纹认证 → 返回已授权的 Cipher；取消/失败返回 null */
private suspend fun awaitBiometric(activity: Activity, title: String, cipher: Cipher): Cipher? =
    suspendCancellableCoroutine { cont ->
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) {
            cont.resume(null)
            return@suspendCancellableCoroutine
        }
        val prompt = BiometricPrompt.Builder(activity)
            .setTitle(title)
            .setSubtitle("验证指纹")
            .setDescription("密钥在 TEE 内，认证通过后 Keystore 才放行本次加解密")
            .setNegativeButton("取消", activity.mainExecutor) { _, _ ->
                if (cont.isActive) cont.resume(null)
            }
            .build()
        prompt.authenticate(
            BiometricPrompt.CryptoObject(cipher),
            CancellationSignal(),
            activity.mainExecutor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    if (cont.isActive) cont.resume(result.cryptoObject?.cipher)
                }

                override fun onAuthenticationError(code: Int, msg: CharSequence) {
                    AgentLog.add("Bio", "auth error $code: $msg")
                    if (cont.isActive) cont.resume(null)
                }
            },
        )
    }

/** 指纹通过后把私钥加密存入 Keystore；任何一步失败返回 false */
private suspend fun saveKey(
    activity: Activity,
    pem: String,
    pubLine: String,
    pubBlob: ByteArray,
    comment: String,
): Boolean {
    return try {
        val prepared = withContext(Dispatchers.IO) {
            KeyVault.ensureKek(KeyVault.KEK_CURRENT, true)
            KeyVault.prepareSeal(KeyVault.KEK_CURRENT)
        }
        val cipher = if (prepared.alreadyAuthorized) {
            prepared.cipher
        } else {
            withContext(Dispatchers.Main) {
                awaitBiometric(activity, "加密保存私钥: $comment", prepared.cipher)
            } ?: return false
        }
        withContext(Dispatchers.IO) {
            // 明文私钥的临时副本用完必须清零（String 本身清不掉，byte[] 可以）
            val plain = pem.toByteArray(Charsets.UTF_8)
            try {
                val sealed = KeyVault.seal(cipher, plain)
                val entry = KeyVault.Entry()
                entry.type = KeyVault.TYPE_SSH
                entry.label = comment
                entry.sigAlg = "ssh-ed25519"
                entry.pubLine = pubLine
                entry.pubBlobB64 = KeyVault.b64(pubBlob)
                entry.sealed = sealed
                entry.kek = KeyVault.KEK_CURRENT
                KeyVault.addEntry(activity, entry)
                AgentLog.add("UI", "已加密保存 $comment (${sealed.totalBytes()}B)")
            } finally {
                java.util.Arrays.fill(plain, 0)
            }
        }
        true
    } catch (t: Throwable) {
        AgentLog.add("UI", "saveKey failed: $t")
        false
    }
}
/** 指纹通过后把 APK 签名私钥加密存入 Keystore；任何一步失败返回 false */
private suspend fun saveApkKey(
    activity: Activity,
    pem: String,
    label: String,
    alg: String,
    chain: List<java.security.cert.X509Certificate>,
): Boolean {
    return try {
        val prepared = withContext(Dispatchers.IO) {
            KeyVault.ensureKek(KeyVault.KEK_CURRENT, true)
            KeyVault.prepareSeal(KeyVault.KEK_CURRENT)
        }
        val cipher = if (prepared.alreadyAuthorized) {
            prepared.cipher
        } else {
            withContext(Dispatchers.Main) {
                awaitBiometric(activity, "加密保存 APK 签名密钥: $label", prepared.cipher)
            } ?: return false
        }
        withContext(Dispatchers.IO) {
            val plain = pem.toByteArray(Charsets.UTF_8)
            try {
                val sealed = KeyVault.seal(cipher, plain)
                val e = KeyVault.Entry()
                e.type = KeyVault.TYPE_APK
                e.label = label
                e.sigAlg = alg
                e.certB64 = chain.joinToString("\n") { KeyVault.b64(it.encoded) }
                e.sealed = sealed
                e.kek = KeyVault.KEK_CURRENT
                KeyVault.addEntry(activity, e)
                AgentLog.add("UI", "已加密保存 APK 证书 $label ($alg, ${sealed.totalBytes()}B)")
            } finally {
                java.util.Arrays.fill(plain, 0)
            }
        }
        true
    } catch (t: Throwable) {
        AgentLog.add("UI", "saveApkKey failed: $t")
        false
    }
}

