package com.surfing.app.feature

import com.surfing.app.core.FakePipeServer
import com.surfing.app.core.ipc.MihomoGateway
import com.surfing.app.core.ipc.SurfRpcClient
import com.surfing.app.core.ipc.TransportMode
import com.surfing.app.core.proto.ConfigTxApplyParams
import com.surfing.app.core.proto.SurfJson
import com.surfing.app.data.AppSigningIdentity
import com.surfing.app.data.CertFingerprintUtils
import com.surfing.app.data.ConfigRepository
import com.surfing.app.data.IpcWhitelistPatcher
import com.surfing.app.data.SigningInfoProvider
import com.surfing.app.data.SurfdTomlPatcher
import com.surfing.app.feature.config.ConfigViewModel
import java.io.File
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import kotlinx.serialization.json.JsonPrimitive
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class SigningAndReleaseGuardTest {
    private val testMainDispatcher = UnconfinedTestDispatcher()

    @Before
    fun setUp() {
        Dispatchers.setMain(testMainDispatcher)
    }

    @After
    fun tearDown() {
        Dispatchers.resetMain()
    }

    @Test
    fun certFingerprintUtilsNormalizesFormatsAndRejectsInvalidInput() {
        val rawHash = CertFingerprintUtils.sha256Hex("SURFING-TEST-CERT".toByteArray())
        assertEquals(64, rawHash.length)
        assertTrue(rawHash.all { it in '0'..'9' || it in 'a'..'f' })

        val colonUpper = CertFingerprintUtils.formatColonUpper(rawHash)
        assertEquals(64 + 31, colonUpper.length)
        assertEquals(rawHash, CertFingerprintUtils.normalizeSha256Hex("  $colonUpper \n"))
        assertEquals(
            rawHash,
            CertFingerprintUtils.normalizeSha256Hex(colonUpper.replace(':', '-')),
        )

        val short = CertFingerprintUtils.shortDisplay(rawHash)
        assertTrue(short.contains("···"))

        assertNull(CertFingerprintUtils.normalizeSha256Hex("too-short"))
        assertNull(CertFingerprintUtils.normalizeSha256Hex("z".repeat(64)))
    }

    @Test
    fun ipcWhitelistPatcherInspectsAndPatchesTomlWithoutLosingCommentsOrSections() {
        val certA = "a1".repeat(32)
        val certB = "b2".repeat(32)
        val certBColonUpper = CertFingerprintUtils.formatColonUpper(certB)
        val identity = AppSigningIdentity(
            packageName = "com.surfing.app",
            certSha256List = listOf(certA),
        )

        val baseToml = """
            # 核心配置注释必须保留
            [core]
            bin_name = "clash"

            [ipc]
            socket_path = "/dev/.surfing/surfd.sock"
            allowed_apk_packages = ["com.other.tool"]
            allowed_apk_cert_sha256 = [
                "$certBColonUpper",
            ]

            [proxy]
            method = "TPROXY"
        """.trimIndent() + "\n"

        // 1. 初始状态：未在白名单中
        val initial = IpcWhitelistPatcher.inspectFromToml(baseToml, "sha0", identity)
        assertFalse(initial.packageAllowed)
        assertFalse(initial.certAllowed)
        assertTrue(initial.certPinningEnabled)
        assertFalse(initial.isFullyPinned)

        // 2. 无损写入当前 APK 包名与证书 SHA-256
        val patched = IpcWhitelistPatcher.patchWhitelistIntoToml(baseToml, "com.surfing.app", certA)
        assertTrue(patched.contains("# 核心配置注释必须保留"))
        assertEquals("clash", SurfdTomlPatcher.readValue(patched, "core", "bin_name"))
        assertEquals("TPROXY", SurfdTomlPatcher.readValue(patched, "proxy", "method"))
        assertEquals("/dev/.surfing/surfd.sock", SurfdTomlPatcher.readValue(patched, "ipc", "socket_path"))

        val after = IpcWhitelistPatcher.inspectFromToml(patched, "sha1", identity)
        assertTrue(after.packageAllowed)
        assertTrue(after.certAllowed)
        assertTrue(after.isFullyPinned)
        assertEquals(listOf("com.other.tool", "com.surfing.app"), after.configuredPackages)
        assertEquals(listOf(certB, certA), after.configuredCertSha256s)

        // 3. 再次以大写冒号格式重复写入：必须去重不膨胀
        val patchedAgain = IpcWhitelistPatcher.patchWhitelistIntoToml(
            patched,
            "com.surfing.app",
            CertFingerprintUtils.formatColonUpper(certA),
        )
        assertEquals(
            listOf(certB, certA),
            SurfdTomlPatcher.readStringArray(patchedAgain, "ipc", "allowed_apk_cert_sha256"),
        )
    }

    @Test
    fun configViewModelEnrollsCurrentApkIntoIpcWhitelistViaConfigTxApply() = runBlocking {
        val certHex = "c3".repeat(32)
        val storedToml = AtomicReference(
            """
            [core]
            bin_name = "clash"

            [ipc]
            socket_path = "/dev/.surfing/surfd.sock"
            allowed_apk_packages = []
            allowed_apk_cert_sha256 = []
            """.trimIndent() + "\n",
        )
        val capturedTx = AtomicReference<ConfigTxApplyParams?>()

        val server = FakePipeServer(TransportMode.ROOT_STDIO) { req, send ->
            when (req.method) {
                "hello" -> send(
                    """{"v":1,"id":${req.id},"result":{"proto_ver":1,"daemon_ver":"8.0.0-alpha.1","caps":["tx_config"]}}""",
                )
                "config.get" -> {
                    val escaped = JsonPrimitive(storedToml.get()).toString()
                    send("""{"v":1,"id":${req.id},"result":{"target":"surfd","content":$escaped,"sha256":"sha_surfd_1"}}""")
                }
                "config.tx_apply" -> {
                    val params = SurfJson.decodeFromJsonElement(ConfigTxApplyParams.serializer(), req.params!!)
                    capturedTx.set(params)
                    storedToml.set(params.content)
                    send("""{"v":1,"id":${req.id},"result":{"tx_id":"tx_ipc","status":"committed","snapshot_id":"snap_0001","warnings":[]}}""")
                }
            }
        }

        val client = SurfRpcClient(
            primaryFactory = { server.openConnection() },
            fallbackFactory = null,
            ioDispatcher = Dispatchers.IO,
        )
        val signingProvider = object : SigningInfoProvider {
            override fun currentAppIdentity() = AppSigningIdentity(
                packageName = "com.surfing.app",
                certSha256List = listOf(certHex),
            )
        }
        val repo = ConfigRepository(client, MihomoGateway(client), signingProvider)
        val vm = ConfigViewModel(repo)

        vm.refreshIpcWhitelist()
        waitUntil { vm.uiState.value.ipcWhitelist != null }
        assertFalse(vm.uiState.value.ipcWhitelist!!.isFullyPinned)

        vm.enrollIpcWhitelist()
        waitUntil { vm.uiState.value.ipcWhitelist?.isFullyPinned == true }

        val tx = capturedTx.get()
        assertNotNull(tx)
        assertEquals("sha_surfd_1", tx!!.expectedSha256)
        assertTrue(tx.content.contains("com.surfing.app"))
        assertTrue(tx.content.contains(certHex))

        client.disconnect()
    }

    @Test
    fun releaseArchitectureGuardsEnforceZeroWebViewZeroBackgroundAndProguardRules() {
        val appDir = locateAppModuleDir()
        val manifestText = File(appDir, "src/main/AndroidManifest.xml").readText()

        // 零后台常驻、零开机自启、零悬浮窗/电池白名单侵入权限
        assertFalse(manifestText.contains("FOREGROUND_SERVICE"))
        assertFalse(manifestText.contains("RECEIVE_BOOT_COMPLETED"))
        assertFalse(manifestText.contains("SYSTEM_ALERT_WINDOW"))
        assertFalse(manifestText.contains("REQUEST_IGNORE_BATTERY_OPTIMIZATIONS"))

        // 必须启用 Android 17 Predictive Back 与系统快捷磁贴
        assertTrue(manifestText.contains("android:enableOnBackInvokedCallback=\"true\""))
        assertTrue(manifestText.contains("android.permission.BIND_QUICK_SETTINGS_TILE"))

        // R8 规则必须同时覆盖 core.proto 与 core.ipc 的 kotlinx.serialization 序列化器
        val proguardText = File(appDir, "proguard-rules.pro").readText()
        assertTrue(proguardText.contains("com.surfing.app.core.proto.**\$\$serializer"))
        assertTrue(proguardText.contains("com.surfing.app.core.ipc.**\$\$serializer"))

        // 源码静态红线：零 WebView、零直连 9090 控制口
        val kotlinRoot = File(appDir, "src/main/kotlin")
        val sourceFiles = kotlinRoot.walkTopDown().filter { it.isFile && it.extension == "kt" }.toList()
        assertTrue(sourceFiles.isNotEmpty())
        for (file in sourceFiles) {
            val content = file.readText()
            assertFalse("发现禁止的 WebView 引用：${file.name}", content.contains("android.webkit"))
            assertFalse("发现禁止的 9090 明文控制口直连：${file.name}", content.contains(":9090"))
        }
    }

    private fun locateAppModuleDir(): File {
        val cwd = File(System.getProperty("user.dir") ?: ".")
        val direct = File(cwd, "src/main/AndroidManifest.xml")
        if (direct.exists()) return cwd
        val nested = File(cwd, "app/src/main/AndroidManifest.xml")
        if (nested.exists()) return File(cwd, "app")
        error("无法定位 android/app 模块目录，当前工作目录：${cwd.absolutePath}")
    }

    private suspend fun waitUntil(timeoutMs: Long = 3_000L, predicate: () -> Boolean) {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            if (predicate()) return
            delay(20L)
        }
        assertTrue("等待状态满足超时", predicate())
    }
}
