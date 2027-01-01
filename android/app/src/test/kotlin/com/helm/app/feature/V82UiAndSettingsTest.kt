package com.helm.app.feature

import com.helm.app.core.FakePipeServer
import com.helm.app.core.ipc.MihomoConnectionItem
import com.helm.app.core.ipc.MihomoConnectionMetadata
import com.helm.app.core.ipc.MihomoGateway
import com.helm.app.core.ipc.HelmRpcClient
import com.helm.app.core.ipc.TransportMode
import com.helm.app.core.proto.ConfigSubSetParams
import com.helm.app.core.proto.ConfigTarget
import com.helm.app.core.proto.ConfigTxApplyParams
import com.helm.app.core.proto.HelmJson
import com.helm.app.core.proto.MihomoProxyHttpParams
import com.helm.app.core.proto.NeighborEntry
import com.helm.app.data.AppFilterRepository
import com.helm.app.data.ConfigRepository
import com.helm.app.data.ConnectionResolver
import com.helm.app.data.DynamicRuleRepository
import com.helm.app.data.InMemoryHotspotAliasStore
import com.helm.app.data.InstalledAppProvider
import com.helm.app.data.ProxyMethodOption
import com.helm.app.data.StatusRepository
import com.helm.app.data.SubscriptionSettingsPatcher
import com.helm.app.feature.config.ConfigViewModel
import com.helm.app.feature.config.FormCheckStatus
import com.helm.app.feature.rules.ConnectionFilter
import com.helm.app.feature.rules.RulesSubTab
import com.helm.app.feature.rules.RulesUiState
import com.helm.app.feature.rules.RulesViewModel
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
        val helmdToml = AtomicReference(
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
                "hello" -> send("""{"v":1,"id":${req.id},"result":{"proto_ver":1,"daemon_ver":"8.2.0","caps":["tx_config"]}}""")
                "status.get" -> send(
                    """{"v":1,"id":${req.id},"result":{"daemon_ver":"8.2.0","daemon_pid":1,"uptime_secs":10,"core_state":"stopped","firewall_phase":"stopped","gate_state":"unknown","proxy_method":"TPROXY","proxy_mode":"blacklist","ipv6_enabled":true,"wifi_bypassed":false,"manual_mode":false,"module_disabled":false}}""",
                )
                "config.sub_get" -> {
                    val escaped = JsonPrimitive(subBlock.get()).toString()
                    send("""{"v":1,"id":${req.id},"result":{"found":true,"block":$escaped,"clash_sha256":"clash_sha_1"}}""")
                }
                "config.get" -> {
                    val isClash = req.params.toString().contains("clash")
                    val content = if (isClash) subBlock.get() else helmdToml.get()
                    val tgt = if (isClash) "clash" else "helmd"
                    val sha = if (isClash) "clash_sha_1" else "helmd_sha_1"
                    val escaped = JsonPrimitive(content).toString()
                    send("""{"v":1,"id":${req.id},"result":{"target":"$tgt","content":$escaped,"sha256":"$sha"}}""")
                }
                "config.snapshots" -> send("""{"v":1,"id":${req.id},"result":[]}""")
                "config.sub_set" -> {
                    val p = HelmJson.decodeFromJsonElement(ConfigSubSetParams.serializer(), req.params!!)
                    dryRunFlags.add(p.dryRun)
                    if (!p.dryRun) subBlock.set(p.block)
                    val status = if (p.dryRun) "validated" else "committed"
                    send("""{"v":1,"id":${req.id},"result":{"tx_id":"tx_sub","status":"$status","warnings":[]}}""")
                }
                "config.tx_apply" -> {
                    val p = HelmJson.decodeFromJsonElement(ConfigTxApplyParams.serializer(), req.params!!)
                    if (p.content.contains("INVALID_YAML")) {
                        send("""{"v":1,"id":${req.id},"error":{"code":"E_CONFIG_VALIDATION_FAILED","message":"YAML 语法错误"}}""")
                    } else {
                        dryRunFlags.add(p.dryRun)
                        if (!p.dryRun && p.target == ConfigTarget.HELMD) {
                            helmdToml.set(p.content)
                        }
                        val status = if (p.dryRun) "validated" else "committed"
                        send("""{"v":1,"id":${req.id},"result":{"tx_id":"tx_cfg","status":"$status","warnings":[]}}""")
                    }
                }
            }
        }

        val client = HelmRpcClient(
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
        assertTrue(helmdToml.get().contains("ipv6 = false"))
        assertTrue(helmdToml.get().contains("mihomo_memlimit_mib = 128"))

        // 3. 脱敏导出隐藏订阅链接
        val redactedExport = vm.buildExportContent(includeSubscriptions = false).getOrThrow()
        assertEquals("helm-config-redacted.yaml", redactedExport.first)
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

        // 按 MAC、归并 IPv4 与自定义备注名搜索热点 IPv6 连接
        val neighbors = listOf(
            NeighborEntry("10.30.49.166", "f6:90:33:3d:5b:55", "wlan2", "REACHABLE"),
            NeighborEntry("2408:8463:6100:124e:90c9:5515:5065:8dd9", "f6:90:33:3d:5b:55", "wlan2", "REACHABLE"),
        )
        val c3 = ConnectionResolver.resolve(
            item = MihomoConnectionItem(
                id = "c3",
                rule = "MATCH",
                chains = listOf("日本-01"),
                metadata = MihomoConnectionMetadata(
                    host = "claude.ai",
                    destinationIP = "160.79.104.10",
                    destinationPort = "443",
                    sourceIP = "2408:8463:6100:124e:90c9:5515:5065:8dd9",
                    sourcePort = "51234",
                ),
            ),
            appLabelMap = emptyMap(),
            neighborsByIp = ConnectionResolver.indexNeighborsByIp(neighbors),
            localIps = setOf("10.0.0.2"),
            deviceAliasesByMac = mapOf("f6:90:33:3d:5b:55" to "客厅 iPad"),
        )
        val withHotspot = RulesUiState(activeConnections = listOf(c1, c3))
        assertEquals(listOf("c3"), withHotspot.copy(connectionQuery = "5b:55").filteredConnections.map { it.id })
        assertEquals(listOf("c3"), withHotspot.copy(connectionQuery = "10.30.49.166").filteredConnections.map { it.id })
        assertEquals(listOf("c3"), withHotspot.copy(connectionQuery = "客厅 iPad").filteredConnections.map { it.id })
    }

    @Test
    fun statusRepositorySetProxyMethodRollsBackHelmdOnFirewallRenewFailure() = runBlocking {
        val helmdToml = AtomicReference(
            """
            [proxy]
            method = "TPROXY"
            mode = "blacklist"
            """.trimIndent() + "\n",
        )
        val rolledBack = java.util.concurrent.atomic.AtomicBoolean(false)
        val renewCalls = java.util.concurrent.atomic.AtomicInteger(0)

        val server = FakePipeServer(TransportMode.UDS_DIRECT) { req, send ->
            when (req.method) {
                "hello" -> send("""{"v":1,"id":${req.id},"result":{"proto_ver":1,"daemon_ver":"8.2.0","caps":["tx_config"]}}""")
                "status.get" -> send(
                    """{"v":1,"id":${req.id},"result":{"daemon_ver":"8.2.0","daemon_pid":1,"uptime_secs":10,"core_state":"running","firewall_phase":"ready","gate_state":"armed","proxy_method":"TPROXY","proxy_mode":"blacklist","ipv6_enabled":true,"wifi_bypassed":false,"manual_mode":false,"module_disabled":false}}""",
                )
                "config.get" -> {
                    val escaped = JsonPrimitive(helmdToml.get()).toString()
                    send("""{"v":1,"id":${req.id},"result":{"target":"helmd","content":$escaped,"sha256":"sha_old"}}""")
                }
                "config.tx_apply" -> {
                    val p = HelmJson.decodeFromJsonElement(ConfigTxApplyParams.serializer(), req.params!!)
                    helmdToml.set(p.content)
                    send("""{"v":1,"id":${req.id},"result":{"tx_id":"tx_1","status":"committed","snapshot_id":"snap_before","warnings":[]}}""")
                }
                "firewall.renew" -> {
                    val n = renewCalls.incrementAndGet()
                    if (n == 1) {
                        send("""{"v":1,"id":${req.id},"error":{"code":"E_FIREWALL_FAILED","message":"tun:Meta"}}""")
                    } else {
                        send("""{"v":1,"id":${req.id},"result":{"method":"TPROXY","gate":"armed","warnings":[]}}""")
                    }
                }
                "config.rollback" -> {
                    rolledBack.set(true)
                    helmdToml.set("[proxy]\nmethod = \"TPROXY\"\nmode = \"blacklist\"\n")
                    send("""{"v":1,"id":${req.id},"result":{"restored_snapshot_id":"snap_before","restored_sha256":"sha_old"}}""")
                }
            }
        }

        val client = HelmRpcClient(
            primaryFactory = { server.openConnection() },
            fallbackFactory = null,
            ioDispatcher = Dispatchers.IO,
        )
        val repo = StatusRepository(client)

        var failedMsg: String? = null
        try {
            repo.setProxyMethod(ProxyMethodOption.TUN)
        } catch (err: Throwable) {
            failedMsg = err.message
        }
        assertNotNull("firewall.renew 失败时必须向上抛出错误", failedMsg)
        assertTrue("错误文案应提示已自动回滚：$failedMsg", failedMsg!!.contains("已自动回滚"))
        assertTrue("失败后必须回滚 helmd.toml 快照", rolledBack.get())
        assertEquals("回滚后应恢复原防火墙规则", 2, renewCalls.get())
        assertTrue(helmdToml.get().contains("mode = \"blacklist\""))

        client.disconnect()
    }

    @Test
    fun subscriptionFormSupportsAllFourProxyMethodsIncludingTunCoreSync() = runBlocking {
        val helmdToml = AtomicReference(
            """
            [core]
            mihomo_dns_forward = true
            mihomo_memlimit_mib = 96
            mihomo_gogc = 35

            [proxy]
            method = "TPROXY"
            mode = "core"

            [routing]
            ipv6 = true
            """.trimIndent() + "\n",
        )
        val renewCount = java.util.concurrent.atomic.AtomicInteger(0)

        val server = FakePipeServer(TransportMode.UDS_DIRECT) { req, send ->
            when (req.method) {
                "hello" -> send("""{"v":1,"id":${req.id},"result":{"proto_ver":1,"daemon_ver":"8.2.0","caps":["tx_config"]}}""")
                "config.sub_get" -> send("""{"v":1,"id":${req.id},"result":{"found":false,"block":null,"clash_sha256":"c1"}}""")
                "config.get" -> {
                    val isClash = req.params.toString().contains("clash")
                    val content = if (isClash) "mode: Rule\n" else helmdToml.get()
                    val tgt = if (isClash) "clash" else "helmd"
                    val escaped = JsonPrimitive(content).toString()
                    send("""{"v":1,"id":${req.id},"result":{"target":"$tgt","content":$escaped,"sha256":"s1"}}""")
                }
                "config.snapshots" -> send("""{"v":1,"id":${req.id},"result":[]}""")
                "status.get" -> send(
                    """{"v":1,"id":${req.id},"result":{"daemon_ver":"8.2.0","daemon_pid":1,"uptime_secs":10,"core_state":"running","firewall_phase":"ready","gate_state":"armed","proxy_method":"MIXED","proxy_mode":"blacklist","ipv6_enabled":true,"wifi_bypassed":false,"manual_mode":false,"module_disabled":false}}""",
                )
                "config.tx_apply" -> {
                    val p = HelmJson.decodeFromJsonElement(ConfigTxApplyParams.serializer(), req.params!!)
                    if (!p.dryRun && p.target == ConfigTarget.HELMD) {
                        helmdToml.set(p.content)
                    }
                    val st = if (p.dryRun) "validated" else "committed"
                    send("""{"v":1,"id":${req.id},"result":{"tx_id":"tx_m","status":"$st","warnings":[]}}""")
                }
                "firewall.renew" -> {
                    renewCount.incrementAndGet()
                    send("""{"v":1,"id":${req.id},"result":{"method":"MIXED","gate":"armed","warnings":[]}}""")
                }
            }
        }

        val client = HelmRpcClient(
            primaryFactory = { server.openConnection() },
            fallbackFactory = null,
            ioDispatcher = Dispatchers.IO,
        )
        val vm = ConfigViewModel(ConfigRepository(client, MihomoGateway(client)))

        vm.loadSubscriptionForm()
        waitUntil { vm.uiState.value.subForm.loaded }
        assertEquals(ProxyMethodOption.TUN, vm.uiState.value.subForm.proxyMethodOption)
        assertEquals("core", vm.uiState.value.subForm.proxyMode)

        // 从 TUN 切到 MIXED：同步回退 mode = blacklist 并提交 + 触发 firewall.renew
        vm.updateSubscriptionForm {
            it.copy(
                proxyMethodOption = ProxyMethodOption.MIXED,
                lastNonTunMethod = "MIXED",
                proxyMode = "blacklist",
            )
        }
        vm.saveSubscriptionForm()
        waitUntil {
            !vm.uiState.value.subForm.isSaving &&
                vm.uiState.value.subForm.checkStatus == FormCheckStatus.Valid
        }
        assertTrue(helmdToml.get().contains("method = \"MIXED\""))
        assertTrue(helmdToml.get().contains("mode = \"blacklist\""))
        assertEquals(1, renewCount.get())

        client.disconnect()
    }

    @Test
    fun configViewModelRejectsMixedAndTunWhenCoreEngineIsMeow() = runBlocking {
        val helmdToml = """
            [core]
            engine = "meow"
            mihomo_dns_forward = true
            mihomo_memlimit_mib = 96
            mihomo_gogc = 35

            [proxy]
            method = "TPROXY"
            mode = "blacklist"

            [routing]
            ipv6 = true
        """.trimIndent() + "\n"
        var txApplyCalls = 0
        val server = FakePipeServer(TransportMode.UDS_DIRECT) { req, send ->
            when (req.method) {
                "hello" -> send("""{"v":1,"id":${req.id},"result":{"proto_ver":1,"daemon_ver":"8.2.0","caps":["tx_config"]}}""")
                "config.sub_get" -> send("""{"v":1,"id":${req.id},"result":{"found":false}}""")
                "config.get" -> {
                    val isClash = req.params.toString().contains("clash")
                    val content = if (isClash) "mode: Rule\n" else helmdToml
                    val tgt = if (isClash) "clash" else "helmd"
                    val escaped = JsonPrimitive(content).toString()
                    send("""{"v":1,"id":${req.id},"result":{"target":"$tgt","content":$escaped,"sha256":"s1"}}""")
                }
                "config.snapshots" -> send("""{"v":1,"id":${req.id},"result":[]}""")
                "config.tx_apply" -> {
                    txApplyCalls++
                    send("""{"v":1,"id":${req.id},"result":{"tx_id":"tx_1","status":"committed","warnings":[]}}""")
                }
            }
        }

        val client = HelmRpcClient(
            primaryFactory = { server.openConnection() },
            fallbackFactory = null,
            ioDispatcher = Dispatchers.IO,
        )
        val vm = ConfigViewModel(ConfigRepository(client, MihomoGateway(client)))

        vm.loadSubscriptionForm()
        waitUntil { vm.uiState.value.subForm.loaded }
        assertTrue(vm.uiState.value.subForm.isMeowCore)

        vm.updateSubscriptionForm { it.copy(proxyMethodOption = ProxyMethodOption.MIXED) }
        vm.saveSubscriptionForm()
        val mixedStatus = vm.uiState.value.subForm.checkStatus
        assertTrue(mixedStatus is FormCheckStatus.Invalid)
        assertTrue((mixedStatus as FormCheckStatus.Invalid).reason.contains("meow 核心暂不支持 Android TUN"))
        assertEquals(0, txApplyCalls)

        vm.updateSubscriptionForm { it.copy(proxyMethodOption = ProxyMethodOption.TUN, proxyMode = "core") }
        vm.saveSubscriptionForm()
        val tunStatus = vm.uiState.value.subForm.checkStatus
        assertTrue(tunStatus is FormCheckStatus.Invalid)
        assertTrue((tunStatus as FormCheckStatus.Invalid).reason.contains("meow 核心暂不支持 Android TUN"))
        assertEquals(0, txApplyCalls)

        client.disconnect()
    }

    @Test
    fun rulesViewModelUpdatesAndClearsHotspotDeviceAliasImmediately() = runBlocking {
        val aliasStore = InMemoryHotspotAliasStore()
        val server = FakePipeServer(TransportMode.UDS_DIRECT) { req, send ->
            when (req.method) {
                "hello" -> send("""{"v":1,"id":${req.id},"result":{"proto_ver":1,"daemon_ver":"8.2.0","caps":["dynamic_rules"]}}""")
                "network.neighbors" -> send(
                    """{"v":1,"id":${req.id},"result":{"entries":[""" +
                        """{"ip":"10.30.49.166","mac":"f6:90:33:3d:5b:55","iface":"wlan2","state":"REACHABLE"},""" +
                        """{"ip":"2408:8463:6100:124e:90c9:5515:5065:8dd9","mac":"f6:90:33:3d:5b:55","iface":"wlan2","state":"REACHABLE"}""" +
                        """]}}""",
                )
                "mihomo.proxy_http" -> {
                    val p = HelmJson.decodeFromJsonElement(MihomoProxyHttpParams.serializer(), req.params!!)
                    val body = if (p.method == "GET" && p.path == "/connections") {
                        """{"downloadTotal":1024,"uploadTotal":512,"connections":[""" +
                            """{"id":"h_v4","upload":10,"download":20,"rule":"MATCH","rulePayload":"","chains":["日本-01"],"metadata":{"host":"example.com","destinationIP":"1.1.1.1","destinationPort":"443","sourceIP":"10.30.49.166"}},""" +
                            """{"id":"h_v6","upload":10,"download":20,"rule":"MATCH","rulePayload":"","chains":["日本-01"],"metadata":{"host":"github.com","destinationIP":"140.82.114.4","destinationPort":"443","sourceIP":"2408:8463:6100:124e:90c9:5515:5065:8dd9"}}""" +
                            """]}"""
                    } else {
                        "{}"
                    }
                    val escaped = JsonPrimitive(body).toString()
                    send("""{"v":1,"id":${req.id},"result":{"status":200,"headers":{},"body":$escaped}}""")
                }
            }
        }

        val client = HelmRpcClient(
            primaryFactory = { server.openConnection() },
            fallbackFactory = null,
            ioDispatcher = Dispatchers.IO,
        )
        val gateway = MihomoGateway(client)
        val dynamicRepo = DynamicRuleRepository(
            rpcClient = client,
            gateway = gateway,
            hotspotAliasStore = aliasStore,
            localIpsProvider = { setOf("127.0.0.1", "10.30.49.192") },
        )
        val vm = RulesViewModel(
            appFilterRepo = AppFilterRepository(client, InstalledAppProvider { emptyMap() }),
            configRepo = ConfigRepository(client, gateway),
            statusRepo = StatusRepository(client),
            dynamicRuleRepo = dynamicRepo,
        )

        vm.refreshConnections()
        waitUntil { vm.uiState.value.activeConnections.size == 2 }
        assertTrue(vm.uiState.value.activeConnections.all { it.source.label == "热点设备 · 5B:55" })

        vm.setHotspotDeviceAlias("F6:90:33:3D:5B:55", "老板的 MacBook")
        assertEquals("老板的 MacBook", aliasStore.loadAll()["f6:90:33:3d:5b:55"])
        assertTrue(vm.uiState.value.activeConnections.all { it.source.label == "老板的 MacBook" })

        vm.setHotspotDeviceAlias("f6:90:33:3d:5b:55", "   ")
        assertNull(aliasStore.loadAll()["f6:90:33:3d:5b:55"])
        assertTrue(vm.uiState.value.activeConnections.all { it.source.label == "热点设备 · 5B:55" })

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
