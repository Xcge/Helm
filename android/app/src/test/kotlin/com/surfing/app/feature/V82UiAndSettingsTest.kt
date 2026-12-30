package com.surfing.app.feature

import com.surfing.app.core.FakePipeServer
import com.surfing.app.core.ipc.MihomoConnectionItem
import com.surfing.app.core.ipc.MihomoConnectionMetadata
import com.surfing.app.core.ipc.MihomoGateway
import com.surfing.app.core.ipc.SurfRpcClient
import com.surfing.app.core.ipc.TransportMode
import com.surfing.app.core.proto.ConfigSubSetParams
import com.surfing.app.core.proto.ConfigTarget
import com.surfing.app.core.proto.ConfigTxApplyParams
import com.surfing.app.core.proto.SurfJson
import com.surfing.app.data.ConfigRepository
import com.surfing.app.data.ConnectionResolver
import com.surfing.app.data.SubscriptionSettingsPatcher
import com.surfing.app.feature.config.ConfigViewModel
import com.surfing.app.feature.config.FormCheckStatus
import com.surfing.app.feature.rules.ConnectionFilter
import com.surfing.app.feature.rules.RulesSubTab
import com.surfing.app.feature.rules.RulesUiState
import java.util.concurrent.CopyOnWriteArrayList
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
class V82UiAndSettingsTest {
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
    fun subscriptionPatcherPreservesYamlAnchorsAndRedactsExports() {
        val sampleSubBlock = """
            # 订阅地址相关（请勿删除）
            A: &A
              filter: "^(?!.*(套餐|过期)).*$"
              use:
              - "1.主要地址"
              - "2.备用地址"
            proxy-providers:
              "1.主要地址":
                <<: *p
                override:
                  additional-prefix: "Main："
                  <<: *proxy_fp
                path: "./proxies/1.主要地址.yaml"
                url: "https://example.com/sub-main?token=secret1"
              "2.备用地址":
                <<: *p
                path: "./proxies/2.备用地址.yaml"
                url: "${SubscriptionSettingsPatcher.DEFAULT_SUB_PLACEHOLDER}"
              "3.额外地址":
                <<: *p
                path: "./proxies/3.额外地址.yaml"
                url: "https://example.com/sub-extra?token=secret3"
            profile: # ↑
        """.trimIndent() + "\n"

        val parsed = SubscriptionSettingsPatcher.parseSubscriptionsFromSubBlock(sampleSubBlock)
        assertEquals("https://example.com/sub-main?token=secret1", parsed.mainUrl)
        assertEquals("", parsed.backupUrl)
        assertEquals("https://example.com/sub-extra?token=secret3", parsed.extraUrl)

        val patched = SubscriptionSettingsPatcher.patchSubscriptionsInSubBlock(
            subBlock = sampleSubBlock,
            mainUrl = "https://sub.new/main.yaml",
            backupUrl = "https://sub.new/backup.yaml",
            extraUrl = "",
        )
        assertTrue(patched.contains("# 订阅地址相关（请勿删除）"))
        assertTrue(patched.contains("<<: *proxy_fp"))
        assertTrue(patched.contains("profile: # ↑"))
        val reparsed = SubscriptionSettingsPatcher.parseSubscriptionsFromSubBlock(patched)
        assertEquals("https://sub.new/main.yaml", reparsed.mainUrl)
        assertEquals("https://sub.new/backup.yaml", reparsed.backupUrl)
        assertEquals("", reparsed.extraUrl)
        assertTrue(patched.contains(SubscriptionSettingsPatcher.DEFAULT_SUB_PLACEHOLDER))

        // 脱敏导出不应包含任何真实订阅 URL
        val redacted = SubscriptionSettingsPatcher.redactClashSubscriptions(patched)
        assertFalse(redacted.contains("https://sub.new/main.yaml"))
        assertFalse(redacted.contains("https://sub.new/backup.yaml"))
        assertTrue(redacted.contains(SubscriptionSettingsPatcher.REDACTED_SUB_PLACEHOLDER))
        assertTrue(redacted.contains("<<: *proxy_fp"))

        // 订阅更新策略组顺序无损切换
        val groupYaml = """
            proxy-groups:
              - name: 订阅更新
                type: select
                proxies:
                  - 🌐 本机·本地直连
                  - 总模式
              - name: 小红书
                type: select
        """.trimIndent() + "\n"
        assertFalse(SubscriptionSettingsPatcher.parseSubUpdateViaProxy(groupYaml))
        val viaProxy = SubscriptionSettingsPatcher.patchSubUpdateViaProxy(groupYaml, viaProxy = true)
        assertTrue(SubscriptionSettingsPatcher.parseSubUpdateViaProxy(viaProxy))
        assertTrue(viaProxy.contains("- name: 小红书"))
        val backDirect = SubscriptionSettingsPatcher.patchSubUpdateViaProxy(viaProxy, viaProxy = false)
        assertFalse(SubscriptionSettingsPatcher.parseSubUpdateViaProxy(backDirect))
    }

    @Test
    fun configViewModelSubscriptionFormValidatesCommitsAndImports() = runBlocking {
        val surfdToml = AtomicReference(
            """
            [core]
            mihomo_dns_forward = true
            mihomo_memlimit_mib = 96
            mihomo_gogc = 35

            [proxy]
            method = "TPROXY"
            mode = "blacklist"

            [routing]
            ipv6 = true
            """.trimIndent() + "\n",
        )
        val subBlock = AtomicReference(
            """
            # 订阅地址相关
            proxy-providers:
              "1.主要地址":
                url: "https://old.example/sub.yaml"
              "2.备用地址":
                url: "${SubscriptionSettingsPatcher.DEFAULT_SUB_PLACEHOLDER}"
              "3.额外地址":
                url: "${SubscriptionSettingsPatcher.DEFAULT_SUB_PLACEHOLDER}"
            profile: # ↑
            """.trimIndent() + "\n",
        )
        val dryRunFlags = CopyOnWriteArrayList<Boolean>()

        val server = FakePipeServer(TransportMode.UDS_DIRECT) { req, send ->
            when (req.method) {
                "hello" -> send("""{"v":1,"id":${req.id},"result":{"proto_ver":1,"daemon_ver":"8.1.0","caps":["tx_config"]}}""")
                "config.sub_get" -> {
                    val escaped = JsonPrimitive(subBlock.get()).toString()
                    send("""{"v":1,"id":${req.id},"result":{"found":true,"block":$escaped,"clash_sha256":"clash_sha_1"}}""")
                }
                "config.get" -> {
                    val isClash = req.params.toString().contains("clash")
                    val content = if (isClash) subBlock.get() else surfdToml.get()
                    val tgt = if (isClash) "clash" else "surfd"
                    val sha = if (isClash) "clash_sha_1" else "surfd_sha_1"
                    val escaped = JsonPrimitive(content).toString()
                    send("""{"v":1,"id":${req.id},"result":{"target":"$tgt","content":$escaped,"sha256":"$sha"}}""")
                }
                "config.snapshots" -> send("""{"v":1,"id":${req.id},"result":[]}""")
                "config.sub_set" -> {
                    val p = SurfJson.decodeFromJsonElement(ConfigSubSetParams.serializer(), req.params!!)
                    dryRunFlags.add(p.dryRun)
                    if (!p.dryRun) subBlock.set(p.block)
                    val status = if (p.dryRun) "validated" else "committed"
                    send("""{"v":1,"id":${req.id},"result":{"tx_id":"tx_sub","status":"$status","warnings":[]}}""")
                }
                "config.tx_apply" -> {
                    val p = SurfJson.decodeFromJsonElement(ConfigTxApplyParams.serializer(), req.params!!)
                    if (p.content.contains("INVALID_YAML")) {
                        send("""{"v":1,"id":${req.id},"error":{"code":"E_CONFIG_VALIDATION_FAILED","message":"YAML 语法错误"}}""")
                    } else {
                        dryRunFlags.add(p.dryRun)
                        if (!p.dryRun && p.target == ConfigTarget.SURFD) {
                            surfdToml.set(p.content)
                        }
                        val status = if (p.dryRun) "validated" else "committed"
                        send("""{"v":1,"id":${req.id},"result":{"tx_id":"tx_cfg","status":"$status","warnings":[]}}""")
                    }
                }
            }
        }

        val client = SurfRpcClient(
            primaryFactory = { server.openConnection() },
            fallbackFactory = null,
            ioDispatcher = Dispatchers.IO,
        )
        val vm = ConfigViewModel(ConfigRepository(client, MihomoGateway(client)))

        vm.loadSubscriptionForm()
        waitUntil { vm.uiState.value.subForm.loaded }
        assertEquals("https://old.example/sub.yaml", vm.uiState.value.subForm.mainSubUrl)
        assertEquals("96", vm.uiState.value.subForm.memLimitMibText)
        assertTrue(vm.uiState.value.subForm.ipv6Enabled)

        // 1. 非法内存上限应在前置校验拦截并给出错误原因
        vm.updateSubscriptionForm { it.copy(memLimitMibText = "10") }
        vm.saveSubscriptionForm()
        val invalid = vm.uiState.value.subForm.checkStatus
        assertTrue(invalid is FormCheckStatus.Invalid)
        assertTrue((invalid as FormCheckStatus.Invalid).reason.contains("32~4096"))
        assertTrue(dryRunFlags.isEmpty())

        // 2. 修正后同时改订阅与 IPv6：先 dryRun=true 再 dryRun=false 提交成功
        vm.updateSubscriptionForm {
            it.copy(
                mainSubUrl = "https://new.example/sub.yaml",
                memLimitMibText = "128",
                ipv6Enabled = false,
            )
        }
        vm.saveSubscriptionForm()
        waitUntil {
            !vm.uiState.value.subForm.isSaving &&
                vm.uiState.value.subForm.checkStatus == FormCheckStatus.Valid
        }
        assertTrue(dryRunFlags.contains(true))
        assertTrue(dryRunFlags.contains(false))
        assertTrue(surfdToml.get().contains("ipv6 = false"))
        assertTrue(surfdToml.get().contains("mihomo_memlimit_mib = 128"))

        // 3. 脱敏导出隐藏订阅链接
        val redactedExport = vm.buildExportContent(includeSubscriptions = false).getOrThrow()
        assertEquals("surfing-config-redacted.yaml", redactedExport.first)
        assertFalse(redactedExport.second.contains("https://new.example/sub.yaml"))
        assertTrue(redactedExport.second.contains(SubscriptionSettingsPatcher.REDACTED_SUB_PLACEHOLDER))

        // 4. 导入非法 YAML 预检拦截；合法 YAML 预检通过待确认
        vm.validateImportedFileForSettings(ConfigTarget.CLASH, "bad.yaml", "INVALID_YAML")
        waitUntil { !vm.uiState.value.subForm.isSaving && vm.uiState.value.subForm.checkStatus is FormCheckStatus.Invalid }
        assertNull(vm.uiState.value.subForm.pendingImport)

        vm.validateImportedFileForSettings(ConfigTarget.CLASH, "good.yaml", "mode: Rule\n")
        waitUntil { !vm.uiState.value.subForm.isSaving && vm.uiState.value.subForm.pendingImport != null }
        assertNotNull(vm.uiState.value.subForm.pendingImport)
        vm.confirmPendingImport()
        waitUntil { !vm.uiState.value.subForm.isSaving && vm.uiState.value.subForm.pendingImport == null }

        client.disconnect()
    }

    @Test
    fun rulesSubTabsAreThreeAndConnectionSearchMatchesIpAppAndDomain() {
        assertEquals(
            listOf("当前连接", "应用分流", "规则与网络"),
            RulesSubTab.entries.map { it.label },
        )

        val c1 = ConnectionResolver.resolve(
            item = MihomoConnectionItem(
                id = "c1",
                rule = "MATCH",
                chains = listOf("日本-01"),
                metadata = MihomoConnectionMetadata(
                    host = "api.github.com",
                    destinationIP = "140.82.114.6",
                    destinationPort = "443",
                    sourceIP = "10.0.0.2",
                    sourcePort = "54321",
                    processPath = "com.xingin.xhs",
                ),
            ),
            appLabelMap = mapOf("com.xingin.xhs" to "小红书"),
            neighborsByIp = emptyMap(),
            localIps = setOf("10.0.0.2"),
        )
        val c2 = ConnectionResolver.resolve(
            item = MihomoConnectionItem(
                id = "c2",
                rule = "RuleSet",
                rulePayload = "CN_域",
                chains = listOf("DIRECT"),
                metadata = MihomoConnectionMetadata(
                    host = "www.bilibili.com",
                    destinationIP = "119.29.29.29",
                    destinationPort = "443",
                    sourceIP = "192.168.43.88",
                    sourcePort = "50001",
                ),
            ),
            appLabelMap = emptyMap(),
            neighborsByIp = emptyMap(),
            localIps = setOf("10.0.0.2"),
        )

        val base = RulesUiState(activeConnections = listOf(c1, c2))
        // 按目标 IP 搜索
        assertEquals(listOf("c1"), base.copy(connectionQuery = "140.82.114").filteredConnections.map { it.id })
        // 按源 IP 搜索（热点设备）
        assertEquals(listOf("c2"), base.copy(connectionQuery = "192.168.43.88").filteredConnections.map { it.id })
        // 按应用名搜索
        assertEquals(listOf("c1"), base.copy(connectionQuery = "小红书").filteredConnections.map { it.id })
        // 按域名搜索 + 筛选联动
        assertEquals(
            emptyList<String>(),
            base.copy(connectionQuery = "github", connectionFilter = ConnectionFilter.DIRECT)
                .filteredConnections.map { it.id },
        )
        assertEquals(
            listOf("c1"),
            base.copy(connectionQuery = "github", connectionFilter = ConnectionFilter.PROXY)
                .filteredConnections.map { it.id },
        )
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
