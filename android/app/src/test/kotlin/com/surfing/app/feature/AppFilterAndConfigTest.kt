package com.surfing.app.feature

import android.service.quicksettings.Tile
import com.surfing.app.core.FakePipeServer
import com.surfing.app.core.ipc.MihomoGateway
import com.surfing.app.core.ipc.SurfRpcClient
import com.surfing.app.core.ipc.TransportMode
import com.surfing.app.core.proto.ConfigTarget
import com.surfing.app.core.proto.ConfigTxApplyParams
import com.surfing.app.core.proto.CoreState
import com.surfing.app.core.proto.FirewallPhase
import com.surfing.app.core.proto.GateState
import com.surfing.app.core.proto.SetBlockListParams
import com.surfing.app.core.proto.SetProxyFilterParams
import com.surfing.app.core.proto.StatusSnapshot
import com.surfing.app.core.proto.SurfJson
import com.surfing.app.data.AppFilterRepository
import com.surfing.app.data.ConfigRepository
import com.surfing.app.data.DynamicRuleRepository
import com.surfing.app.data.InstalledAppMeta
import com.surfing.app.data.StatusRepository
import com.surfing.app.data.SurfdTomlPatcher
import com.surfing.app.feature.config.ConfigViewModel
import com.surfing.app.feature.config.EditorMode
import com.surfing.app.feature.rules.RulesViewModel
import com.surfing.app.tile.SurfTileService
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
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class AppFilterAndConfigTest {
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
    fun tomlPatcherHandlesMultilineArraysWithoutLeavingResidue() {
        val multilineToml = """
            [network_control]
            enable = true
            blacklist_wifi_ssids = [
                "Company-Guest-5G",
                "Home \"Quoted\" WiFi",
            ]
            wifi_list_mode = "blacklist"
        """.trimIndent() + "\n"

        val parsed = SurfdTomlPatcher.readStringArray(multilineToml, "network_control", "blacklist_wifi_ssids")
        assertEquals(listOf("Company-Guest-5G", "Home \"Quoted\" WiFi"), parsed)

        val updated = SurfdTomlPatcher.patchSingleValue(
            multilineToml,
            "network_control",
            "blacklist_wifi_ssids",
            SurfdTomlPatcher.formatStringArray(listOf("ChinaNet-615")),
        )
        assertEquals(
            listOf("ChinaNet-615"),
            SurfdTomlPatcher.readStringArray(updated, "network_control", "blacklist_wifi_ssids"),
        )
        assertTrue(!updated.contains("Company-Guest-5G"))
        assertEquals("blacklist", SurfdTomlPatcher.readValue(updated, "network_control", "wifi_list_mode"))
    }

    @Test
    fun rulesAndConfigViewModelsSupportDualSpace999SubBlockAndRollback() = runBlocking {
        val savedProxyFilter = AtomicReference<SetProxyFilterParams?>()
        val savedBlockList = AtomicReference<SetBlockListParams?>()
        val rolledBackId = AtomicReference<String?>()

        val surfdToml = """
            [proxy]
            mode = "blacklist"
            user_packages_list = [
                "0:com.tencent.mm",
            ]
            gid_list = []

            [network_control]
            enable = true
            wifi_list_mode = "blacklist"
            blacklist_wifi_ssids = ["Company-Guest-5G"]

            [hotspot]
            enable_ap_proxy = true
            tether_offload = false
            ap_bypass_dns = "223.5.5.5"

            [routing]
            bypass_ike_natt = false
        """.trimIndent() + "\n"

        val server = FakePipeServer(TransportMode.UDS_DIRECT) { req, send ->
            when (req.method) {
                "hello" -> send(
                    """{"v":1,"id":${req.id},"result":{"proto_ver":1,"daemon_ver":"8.0.0-alpha.1","caps":["tx_config","uid_block","wifi_filter"]}}""",
                )
                "apps.list_uids" -> send(
                    """{"v":1,"id":${req.id},"result":[
                        {"package_name":"com.tencent.mm","app_id":10200,"user_id":0,"effective_uid":10200},
                        {"package_name":"com.tencent.mm","app_id":10200,"user_id":999,"effective_uid":99910200},
                        {"package_name":"com.example.ad","app_id":10321,"user_id":0,"effective_uid":10321}
                    ]}""",
                )
                "config.get" -> {
                    val target = req.params.toString()
                    val body = when {
                        target.contains("block_list") -> "0:com.example.ad\n"
                        target.contains("clash") -> "mixed-port: 7890\n"
                        else -> surfdToml
                    }
                    val tgtName = when {
                        target.contains("block_list") -> "block_list"
                        target.contains("clash") -> "clash"
                        else -> "surfd"
                    }
                    val escaped = JsonPrimitive(body).toString()
                    send("""{"v":1,"id":${req.id},"result":{"target":"$tgtName","content":$escaped,"sha256":"sha_v1"}}""")
                }
                "apps.set_proxy_filter" -> {
                    savedProxyFilter.set(
                        SurfJson.decodeFromJsonElement(SetProxyFilterParams.serializer(), req.params!!),
                    )
                    send("""{"v":1,"id":${req.id},"result":{"updated":true,"applied":true}}""")
                }
                "apps.set_block_list" -> {
                    savedBlockList.set(
                        SurfJson.decodeFromJsonElement(SetBlockListParams.serializer(), req.params!!),
                    )
                    send("""{"v":1,"id":${req.id},"result":{"updated":true,"applied":true,"count":1}}""")
                }
                "config.snapshots" -> send(
                    """{"v":1,"id":${req.id},"result":[
                        {"snapshot_id":"snap_0005","target":"clash","created_ts_ms":1735473600000,"size_bytes":18400,"reason":"更新订阅"}
                    ]}""",
                )
                "config.sub_get" -> send(
                    """{"v":1,"id":${req.id},"result":{"found":true,"block":"# 订阅地址相关\nurl: old\nprofile: # ↑\n","clash_sha256":"clash_sha_1"}}""",
                )
                "config.sub_set" -> {
                    if (req.params.toString().contains("BROKEN_YAML")) {
                        send("""{"v":1,"id":${req.id},"error":{"code":"E_CONFIG_VALIDATION_FAILED","message":"line 2 syntax error"}}""")
                    } else {
                        send("""{"v":1,"id":${req.id},"result":{"tx_id":"tx_1","status":"committed","snapshot_id":"snap_0006","warnings":[]}}""")
                    }
                }
                "config.rollback" -> {
                    rolledBackId.set("snap_0005")
                    send("""{"v":1,"id":${req.id},"result":{"restored_snapshot_id":"snap_0005","restored_sha256":"sha_old"}}""")
                }
            }
        }

        val client = SurfRpcClient(
            primaryFactory = { server.openConnection() },
            fallbackFactory = null,
            ioDispatcher = Dispatchers.IO,
        )
        val gateway = MihomoGateway(client)
        val appRepo = AppFilterRepository(client) {
            mapOf(
                "com.tencent.mm" to InstalledAppMeta("微信", isSystem = false),
                "com.example.ad" to InstalledAppMeta("推广组件", isSystem = false),
            )
        }
        val configRepo = ConfigRepository(client, gateway)
        val statusRepo = StatusRepository(client)
        val dynamicRuleRepo = DynamicRuleRepository(client, gateway)

        // 1. RulesViewModel：识别双开 999、勾选双开微信、提交 apply_now=true
        val rulesVm = RulesViewModel(appRepo, configRepo, statusRepo, dynamicRuleRepo)
        rulesVm.loadApps()
        waitUntil { rulesVm.uiState.value.apps.size == 3 }
        val dualWechat = rulesVm.uiState.value.apps.first { it.userPackageKey == "999:com.tencent.mm" }
        assertTrue(dualWechat.isDualSpace)
        assertEquals(99_910_200, dualWechat.effectiveUid)

        rulesVm.toggleAppProxy("999:com.tencent.mm")
        rulesVm.saveProxyFilter()
        waitUntil { savedProxyFilter.get() != null }
        assertTrue(savedProxyFilter.get()!!.applyNow)
        assertEquals(
            listOf("0:com.tencent.mm", "999:com.tencent.mm"),
            savedProxyFilter.get()!!.userPackagesList,
        )

        rulesVm.saveBlockList()
        waitUntil { savedBlockList.get() != null }
        assertEquals(listOf("0:com.example.ad"), savedBlockList.get()!!.packages)

        // 2. ConfigViewModel：订阅块编辑、预检失败弹窗保留草稿、合法提交与快照回滚
        val cfgVm = ConfigViewModel(configRepo)
        cfgVm.selectTarget(ConfigTarget.CLASH)
        waitUntil { cfgVm.uiState.value.snapshots.size == 1 }

        cfgVm.openSubBlockEditor()
        waitUntil { cfgVm.uiState.value.editorMode == EditorMode.SUBSCRIPTION_BLOCK }

        // 模拟写入错误 YAML：必须弹告警且保持编辑器打开不丢草稿
        cfgVm.updateDraftContent("BROKEN_YAML")
        cfgVm.submitEditor(dryRun = true)
        waitUntil { cfgVm.uiState.value.validationAlert != null }
        assertEquals("E_CONFIG_VALIDATION_FAILED", cfgVm.uiState.value.validationAlert?.code)
        assertEquals(EditorMode.SUBSCRIPTION_BLOCK, cfgVm.uiState.value.editorMode)

        // 修正后正式提交
        cfgVm.dismissValidationAlert()
        cfgVm.updateDraftContent("# 订阅地址相关\nurl: new\nprofile: # ↑\n")
        cfgVm.submitEditor(dryRun = false)
        waitUntil { cfgVm.uiState.value.editorMode == EditorMode.NONE }

        // 快照一键回滚
        val snap = cfgVm.uiState.value.snapshots.first()
        cfgVm.requestRollback(snap)
        assertNotNull(cfgVm.uiState.value.pendingRollbackSnapshot)
        cfgVm.confirmRollback()
        waitUntil { rolledBackId.get() == "snap_0005" }

        client.disconnect()
    }

    @Test
    fun tilePresentationMapsRunningPausedStoppedAndOfflineAccurately() {
        assertEquals(Tile.STATE_UNAVAILABLE, SurfTileService.computePresentation(null).tileState)

        val base = StatusSnapshot(
            daemonVer = "8.0.0",
            daemonPid = 1,
            uptimeSecs = 10,
            coreState = CoreState.RUNNING,
            firewallPhase = FirewallPhase.READY,
            gateState = GateState.ARMED,
            proxyMethod = "TPROXY",
            proxyMode = "blacklist",
            ipv6Enabled = true,
            wifiBypassed = false,
            manualMode = false,
            moduleDisabled = false,
        )
        val active = SurfTileService.computePresentation(base)
        assertEquals(Tile.STATE_ACTIVE, active.tileState)
        assertEquals("TPROXY · 运行中", active.subtitle)

        val paused = SurfTileService.computePresentation(base.copy(gateState = GateState.DISARMED))
        assertEquals(Tile.STATE_INACTIVE, paused.tileState)
        assertTrue(paused.subtitle.contains("暂停"))

        val stopped = SurfTileService.computePresentation(
            base.copy(coreState = CoreState.STOPPED, firewallPhase = FirewallPhase.STOPPED),
        )
        assertEquals(Tile.STATE_INACTIVE, stopped.tileState)
        assertEquals("代理已停止", stopped.subtitle)
    }

    @Test
    fun configViewModelImportsLocalFileDraftAndCommitsAtomically() = runBlocking {
        val capturedTx = AtomicReference<ConfigTxApplyParams?>()
        val server = FakePipeServer(TransportMode.UDS_DIRECT) { req, send ->
            when (req.method) {
                "hello" -> send(
                    """{"v":1,"id":${req.id},"result":{"proto_ver":1,"daemon_ver":"8.0.0-alpha.1","caps":["tx_config"]}}""",
                )
                "config.get" -> send(
                    """{"v":1,"id":${req.id},"result":{"target":"clash","content":"mixed-port: 7890\n","sha256":"sha_before_import"}}""",
                )
                "config.tx_apply" -> {
                    capturedTx.set(
                        SurfJson.decodeFromJsonElement(ConfigTxApplyParams.serializer(), req.params!!),
                    )
                    send("""{"v":1,"id":${req.id},"result":{"tx_id":"tx_imp","status":"committed","snapshot_id":"snap_0002","warnings":[]}}""")
                }
                "config.snapshots" -> send("""{"v":1,"id":${req.id},"result":[]}""")
            }
        }
        val client = SurfRpcClient(
            primaryFactory = { server.openConnection() },
            fallbackFactory = null,
            ioDispatcher = Dispatchers.IO,
        )
        val vm = ConfigViewModel(ConfigRepository(client, MihomoGateway(client)))

        // 模拟带 UTF-8 BOM 的本地 YAML 文件导入
        vm.openImportedDraft(ConfigTarget.CLASH, "my_clash.yaml", "\uFEFFtproxy-port: 1536\nmode: Rule\n")
        waitUntil { vm.uiState.value.editorMode == EditorMode.FULL_CONFIG }
        assertEquals("导入文件：my_clash.yaml", vm.uiState.value.draftReason)
        assertEquals("tproxy-port: 1536\nmode: Rule\n", vm.uiState.value.draftContent)

        vm.submitEditor(dryRun = false)
        waitUntil { vm.uiState.value.editorMode == EditorMode.NONE }

        val tx = capturedTx.get()
        assertNotNull(tx)
        assertEquals("sha_before_import", tx!!.expectedSha256)
        assertEquals("导入文件：my_clash.yaml", tx.reason)
        assertTrue(tx.content.startsWith("tproxy-port: 1536"))

        client.disconnect()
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
