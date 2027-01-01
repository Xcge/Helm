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
import kotlinx.coroutines.launch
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

    @Test
    fun enrollIpcWhitelistFailureExposesValidationAlertWithoutEditorOpenAndClearsOnDismiss() = runBlocking {
        val server = FakePipeServer(TransportMode.UDS_DIRECT) { req, send ->
            when (req.method) {
                "hello" -> send("""{"v":1,"id":${req.id},"result":{"proto_ver":1,"daemon_ver":"8.2.0","caps":["tx_config"]}}""")
                "config.get" -> send(
                    """{"v":1,"id":${req.id},"error":{"code":"E_UNAUTHORIZED","message":"权限不足，需先通过 Root 写入白名单"}}""",
                )
            }
        }
        val client = HelmRpcClient(
            primaryFactory = { server.openConnection() },
            fallbackFactory = null,
            ioDispatcher = Dispatchers.IO,
        )
        val vm = ConfigViewModel(ConfigRepository(client, MihomoGateway(client)))

        // 模拟在「安全与授权」页点击一键绑定免 Root（此时编辑页处于关闭状态）
        vm.enrollIpcWhitelist()
        waitUntil { !vm.uiState.value.isWhitelistBusy && vm.uiState.value.validationAlert != null }
        val alert = vm.uiState.value.validationAlert
        assertNotNull(alert)
        assertEquals("写入授权白名单失败", alert!!.title)
        assertTrue(alert.detail.contains("权限不足") || alert.detail.isNotBlank())
        assertEquals(
            "原配置未受损，请检查原因后重试",
            com.helm.app.feature.config.validationAlertSubtitle(hasDraft = false),
        )
        assertEquals(
            "原配置未受损，已保留当前草稿供修改",
            com.helm.app.feature.config.validationAlertSubtitle(hasDraft = true),
        )

        // 关闭弹窗后必须彻底清空，不再残留成后续编辑页的幽灵弹窗
        vm.dismissValidationAlert()
        assertNull(vm.uiState.value.validationAlert)

        client.disconnect()
        client.close()
    }

    @Test
    fun subscriptionPatcherHandlesHashFragmentsHealthCheckUrlAndGroupIndentExit() {
        val subBlock = """
            proxy-providers:
              "1.主要地址":
                <<: *p
                health-check:
                  enable: true
                  url: https://www.gstatic.com/generate_204
                url: https://airport.example/sub?token=abc#MyAirport # 行尾注释
              "2.备用地址":
                <<: *p
                health-check:
                  url: "https://cp.cloudflare.com/generate_204"
                url: "https://backup.example/sub#TeamB" # 备注
              "3.额外地址":
                url: "${SubscriptionSettingsPatcher.DEFAULT_SUB_PLACEHOLDER}"
        """.trimIndent() + "\n"

        val parsed = SubscriptionSettingsPatcher.parseSubscriptionsFromSubBlock(subBlock)
        assertEquals("https://airport.example/sub?token=abc#MyAirport", parsed.mainUrl)
        assertEquals("https://backup.example/sub#TeamB", parsed.backupUrl)
        assertEquals("", parsed.extraUrl)

        val patched = SubscriptionSettingsPatcher.patchSubscriptionsInSubBlock(
            subBlock = subBlock,
            mainUrl = "https://new.example/sub?k=1#MainNode",
            backupUrl = "https://new.example/line1\nline2",
            extraUrl = "",
        )
        // health-check.url 必须完好无损，不被误改
        assertTrue(patched.contains("      url: https://www.gstatic.com/generate_204"))
        assertTrue(patched.contains("      url: \"https://cp.cloudflare.com/generate_204\""))
        // 含 #fragment 与行尾注释保留，\n 被转义防破坏 YAML
        assertTrue(patched.contains("    url: \"https://new.example/sub?k=1#MainNode\" # 行尾注释"))
        assertTrue(patched.contains("    url: \"https://new.example/line1\\nline2\" # 备注"))
        val reparsed = SubscriptionSettingsPatcher.parseSubscriptionsFromSubBlock(patched)
        assertEquals("https://new.example/sub?k=1#MainNode", reparsed.mainUrl)
        assertEquals("https://new.example/line1\nline2", reparsed.backupUrl)

        // 脱敏导出仅替换 provider 首级 url，保留 health-check.url
        val redacted = SubscriptionSettingsPatcher.redactClashSubscriptions(patched)
        assertFalse(redacted.contains("https://new.example/sub?k=1#MainNode"))
        assertTrue(redacted.contains("https://www.gstatic.com/generate_204"))
        assertTrue(redacted.contains("https://cp.cloudflare.com/generate_204"))
        assertTrue(redacted.contains("    url: \"${SubscriptionSettingsPatcher.REDACTED_SUB_PLACEHOLDER}\" # 行尾注释"))

        // 订阅更新组为最后一个组且后续紧跟顶层 rules:（indent < groupIndent），不得误匹配后面块
        val tailGroupYaml = """
            proxy-groups:
              - name: 订阅更新
                type: select
            rules:
              - MATCH,DIRECT
            other:
              proxies:
                - A
                - B
        """.trimIndent() + "\n"
        assertFalse(SubscriptionSettingsPatcher.parseSubUpdateViaProxy(tailGroupYaml))
        assertEquals(tailGroupYaml, SubscriptionSettingsPatcher.patchSubUpdateViaProxy(tailGroupYaml, viaProxy = true))
    }

    @Test
    fun diagnosticsStatusSummaryAuditFindingsAndRepairRefreshWorkAccurately() = runBlocking {
        // 1. 状态卡综合判定覆盖离线兜底、防火墙失败、已停止、巡检异常与正常
        val offline = com.helm.app.feature.diagnostics.resolveDiagnosticsStatusSummary(
            isOfflineFallback = true,
            runtimeStatus = null,
            fwCheck = null,
        )
        assertEquals("离线兜底", offline.title)

        val stoppedStatus = com.helm.app.core.proto.StatusSnapshot(
            daemonVer = "8.2.0",
            daemonPid = 1,
            uptimeSecs = 10,
            coreState = com.helm.app.core.proto.CoreState.STOPPED,
            firewallPhase = com.helm.app.core.proto.FirewallPhase.STOPPED,
            gateState = com.helm.app.core.proto.GateState.UNKNOWN,
            proxyMethod = "TPROXY",
            proxyMode = "blacklist",
            ipv6Enabled = true,
            wifiBypassed = false,
            manualMode = false,
            moduleDisabled = false,
        )
        assertEquals(
            "已停止",
            com.helm.app.feature.diagnostics.resolveDiagnosticsStatusSummary(false, stoppedStatus, null).title,
        )
        assertEquals(
            "防火墙异常",
            com.helm.app.feature.diagnostics.resolveDiagnosticsStatusSummary(
                false,
                stoppedStatus.copy(firewallPhase = com.helm.app.core.proto.FirewallPhase.FAILED),
                null,
            ).title,
        )
        val brokenCheck = com.helm.app.core.proto.FirewallCheckResult(
            ok = false,
            phase = com.helm.app.core.proto.FirewallPhase.READY,
            gate = com.helm.app.core.proto.GateState.ARMED,
            issues = listOf("ip-rule-2024", "box-local"),
            elapsedMs = 12,
        )
        assertEquals(
            "异常 2 项",
            com.helm.app.feature.diagnostics.resolveDiagnosticsStatusSummary(
                false,
                stoppedStatus.copy(
                    coreState = com.helm.app.core.proto.CoreState.RUNNING,
                    firewallPhase = com.helm.app.core.proto.FirewallPhase.READY,
                ),
                brokenCheck,
            ).title,
        )

        // 2. 安全审计 helmdWarnings 必须映射为 .message（非 data class toString）
        val audit = com.helm.app.core.proto.ConfigAuditResult(
            ok = true,
            portMismatches = emptyList(),
            clashFindings = emptyList(),
            helmdWarnings = listOf(
                com.helm.app.core.proto.ConfigAuditWarning("W_DEMO", "示例安全提醒文案"),
            ),
        )
        val findings = com.helm.app.feature.config.formatAuditFindings(audit)
        assertEquals(listOf("示例安全提醒文案"), findings)

        // 3. runFirewallRepair 成功后同步刷新 fwCheck 与 runtimeStatus；切核异常写入 lastCoreSwitchError 而非回滚理由
        var repaired = false
        val server = FakePipeServer(TransportMode.UDS_DIRECT) { req, send ->
            when (req.method) {
                "hello" -> send("""{"v":1,"id":${req.id},"result":{"proto_ver":1,"daemon_ver":"8.2.0","caps":["core_switch"]}}""")
                "status.get" -> {
                    val phase = if (repaired) "ready" else "failed"
                    send("""{"v":1,"id":${req.id},"result":{"daemon_ver":"8.2.0","daemon_pid":1,"uptime_secs":10,"core_state":"running","firewall_phase":"$phase","gate_state":"armed","proxy_method":"TPROXY","proxy_mode":"blacklist","ipv6_enabled":true,"wifi_bypassed":false,"manual_mode":false,"module_disabled":false,"core_engine":"mihomo"}}""")
                }
                "firewall.check" -> {
                    val ok = repaired
                    val phase = if (ok) "ready" else "failed"
                    val issues = if (ok) "[]" else """["ip-rule-2024"]"""
                    send("""{"v":1,"id":${req.id},"result":{"ok":$ok,"phase":"$phase","gate":"armed","issues":$issues,"elapsed_ms":8}}""")
                }
                "firewall.repair" -> {
                    repaired = true
                    send("""{"v":1,"id":${req.id},"result":{"repaired":true,"ok":true,"phase":"ready","gate":"armed","issues_before":["ip-rule-2024"],"warnings":[],"elapsed_ms":35}}""")
                }
                "core.engines" -> send("""{"v":1,"id":${req.id},"result":{"active_engine":"mihomo","switch_state":"idle","engines":[{"engine":"mihomo","bin_path":"/bin/clash","available":true,"active":true,"version":"1.0"},{"engine":"meow","bin_path":"/bin/meow","available":true,"active":false,"version":"0.34.2"}]}}""")
                "core.switch" -> send("""{"v":1,"id":${req.id},"error":{"code":"E_LOCK_BUSY","message":"另一个切换正在进行"}}""")
            }
        }
        val client = HelmRpcClient(
            primaryFactory = { server.openConnection() },
            fallbackFactory = null,
            ioDispatcher = Dispatchers.IO,
        )
        client.ensureConnected()
        val diagVm = com.helm.app.feature.diagnostics.DiagnosticsViewModel(
            statusRepo = StatusRepository(client),
            diagRepo = com.helm.app.data.DiagnosticsRepository(client, MihomoGateway(client)),
        )
        diagVm.ensureFirewallChecked()
        waitUntil { diagVm.uiState.value.fwCheck?.ok == false }

        diagVm.runFirewallRepair()
        waitUntil { diagVm.uiState.value.busyAction == null && diagVm.uiState.value.fwCheck?.ok == true }
        assertEquals(com.helm.app.core.proto.FirewallPhase.READY, diagVm.uiState.value.runtimeStatus?.firewallPhase)

        // 切核抛出异常时必须写入 lastCoreSwitchError，而 lastCoreRollbackReason 必须保持 null
        waitUntil { diagVm.uiState.value.isMeowAvailable }
        diagVm.requestSwitchCore("meow")
        diagVm.confirmSwitchCore()
        waitUntil { !diagVm.uiState.value.isSwitchingCore && diagVm.uiState.value.lastCoreSwitchError != null }
        assertNull(diagVm.uiState.value.lastCoreRollbackReason)
        assertTrue(diagVm.uiState.value.lastCoreSwitchError!!.contains("切换正在进行"))

        client.disconnect()
        client.close()
    }

    @Test
    fun networkPolicyUsesLatestShaCallsBypassDisableAndRollsBackOnFailure() = runBlocking {
        val helmdToml = AtomicReference(
            """
            [network_control]
            enable = true
            bypass_via_iptables = true
            enable_cellular_proxy = true
            enable_wifi_proxy = true
            enable_ssid_filter = true
            enable_mac_filter = false
            wifi_list_mode = "blacklist"
            blacklist_wifi_ssids = []
            whitelist_wifi_ssids = []
            blacklist_wifi_macs = []
            whitelist_wifi_macs = []

            [hotspot]
            enable_ap_proxy = true
            enable_usb_proxy = true
            enable_bt_proxy = false
            tether_offload = false
            ap_bypass_dns = "223.5.5.5"

            [routing]
            bypass_ike_natt = false
            """.trimIndent() + "\n",
        )
        val serverSha = AtomicReference("sha_v1")
        val receivedExpectedShas = CopyOnWriteArrayList<String?>()
        val fwActions = CopyOnWriteArrayList<String>()
        var failNextApply = false

        val server = FakePipeServer(TransportMode.UDS_DIRECT) { req, send ->
            when (req.method) {
                "hello" -> send("""{"v":1,"id":${req.id},"result":{"proto_ver":1,"daemon_ver":"8.2.0","caps":["tx_config"]}}""")
                "network.wifi_status" -> send("""{"v":1,"id":${req.id},"result":{"connected":true,"ssid":"HomeWiFi","bssid":"aa:bb:cc:dd:ee:ff","wifi_bypassed":true,"network_control_enabled":true}}""")
                "status.get" -> send("""{"v":1,"id":${req.id},"result":{"daemon_ver":"8.2.0","daemon_pid":1,"uptime_secs":10,"core_state":"running","firewall_phase":"ready","gate_state":"armed","proxy_method":"TPROXY","proxy_mode":"blacklist","ipv6_enabled":true,"wifi_bypassed":true,"manual_mode":false,"module_disabled":false}}""")
                "config.get" -> {
                    val escaped = JsonPrimitive(helmdToml.get()).toString()
                    send("""{"v":1,"id":${req.id},"result":{"target":"helmd","content":$escaped,"sha256":"${serverSha.get()}"}}""")
                }
                "config.tx_apply" -> {
                    val p = HelmJson.decodeFromJsonElement(ConfigTxApplyParams.serializer(), req.params!!)
                    receivedExpectedShas.add(p.expectedSha256)
                    if (failNextApply) {
                        send("""{"v":1,"id":${req.id},"error":{"code":"E_INTERNAL","message":"模拟写入失败"}}""")
                    } else if (p.expectedSha256 != serverSha.get()) {
                        send("""{"v":1,"id":${req.id},"error":{"code":"E_CONFLICT","message":"sha256 不匹配"}}""")
                    } else {
                        helmdToml.set(p.content)
                        serverSha.set("sha_v3")
                        send("""{"v":1,"id":${req.id},"result":{"tx_id":"tx_1","status":"committed","warnings":[]}}""")
                    }
                }
                "firewall.bypass_disable" -> {
                    fwActions.add("bypass_disable")
                    send("""{"v":1,"id":${req.id},"result":{"ok":true}}""")
                }
                "firewall.renew" -> {
                    fwActions.add("renew")
                    send("""{"v":1,"id":${req.id},"result":{"ok":true}}""")
                }
            }
        }
        val client = HelmRpcClient(
            primaryFactory = { server.openConnection() },
            fallbackFactory = null,
            ioDispatcher = Dispatchers.IO,
        )
        val gateway = MihomoGateway(client)
        val vm = RulesViewModel(
            appFilterRepo = AppFilterRepository(client, InstalledAppProvider { emptyMap() }),
            configRepo = ConfigRepository(client, gateway),
            statusRepo = StatusRepository(client),
            dynamicRuleRepo = DynamicRuleRepository(client, gateway, InMemoryHotspotAliasStore()),
        )

        vm.loadWifiAndHotspot()
        waitUntil { !vm.uiState.value.isLoading && vm.uiState.value.policy.sha256 == "sha_v1" }

        // 模拟别处修改了 helmd.toml 导致远端 sha 变为 sha_v2，此处关闭 wifiControlEnable 仍应使用最新 current.sha256 且调 bypass_disable
        serverSha.set("sha_v2")
        vm.updateAndSavePolicy { it.copy(wifiControlEnable = false) }
        waitUntil { vm.uiState.value.busyAction == null && vm.uiState.value.policy.sha256 == "sha_v3" }
        assertEquals(listOf("sha_v2"), receivedExpectedShas)
        assertTrue(fwActions.contains("bypass_disable"))
        assertFalse(vm.uiState.value.policy.wifiControlEnable)

        // 保存失败时必须自动回滚回 previousPolicy
        failNextApply = true
        vm.updateAndSavePolicy { it.copy(bypassIkeNatt = true) }
        waitUntil { vm.uiState.value.busyAction == null }
        assertFalse("保存失败后本地开关必须回滚", vm.uiState.value.policy.bypassIkeNatt)

        client.disconnect()
        client.close()
    }

    @Test
    fun overviewTunGateIsBlockedAndProxySingleDelayPropagatesCancellation() = runBlocking {
        val server = FakePipeServer(TransportMode.UDS_DIRECT) { req, send ->
            when (req.method) {
                "hello" -> send("""{"v":1,"id":${req.id},"result":{"proto_ver":1,"daemon_ver":"8.2.0","caps":[]}}""")
                "events.subscribe" -> send("""{"v":1,"id":${req.id},"result":{"subscribed":true}}""")
                "status.get" -> send("""{"v":1,"id":${req.id},"result":{"daemon_ver":"8.2.0","daemon_pid":1,"uptime_secs":120,"core_state":"running","firewall_phase":"ready","gate_state":"unknown","proxy_method":"TPROXY","proxy_mode":"core","ipv6_enabled":true,"wifi_bypassed":false,"manual_mode":false,"module_disabled":false,"core_engine":"mihomo"}}""")
                "network.wifi_status" -> send("""{"v":1,"id":${req.id},"result":{"connected":false,"wifi_bypassed":false,"network_control_enabled":false}}""")
                "config.get" -> send("""{"v":1,"id":${req.id},"result":{"target":"helmd","content":"[network_control]\nenable = false\n","sha256":"s1"}}""")
                "mihomo.proxy_http" -> {
                    val p = HelmJson.decodeFromJsonElement(MihomoProxyHttpParams.serializer(), req.params!!)
                    when {
                        p.path.contains("/delay") -> {
                            // 故意不回复，让测速 RPC 保持挂起等待调用方取消协程
                        }
                        p.path.startsWith("/configs") -> {
                            send("""{"v":1,"id":${req.id},"result":{"status":200,"body":"{\"mode\":\"rule\"}"}}""")
                        }
                        p.path.startsWith("/providers/proxies") -> {
                            send("""{"v":1,"id":${req.id},"result":{"status":200,"body":"{\"providers\":{}}"}}""")
                        }
                        else -> {
                            send("""{"v":1,"id":${req.id},"result":{"status":200,"body":"{\"proxies\":{}}"}}""")
                        }
                    }
                }
            }
        }
        val client = HelmRpcClient(
            primaryFactory = { server.openConnection() },
            fallbackFactory = null,
            ioDispatcher = Dispatchers.IO,
        )
        val statusRepo = StatusRepository(client)
        val proxyRepo = com.helm.app.data.ProxyRepository(MihomoGateway(client))
        val overviewVm = com.helm.app.feature.overview.OverviewViewModel(statusRepo, proxyRepo)

        waitUntil { overviewVm.uiState.value.status != null && !overviewVm.uiState.value.isLoading }
        assertEquals(ProxyMethodOption.TUN, overviewVm.uiState.value.activeMethod)

        // TUN 模式下点击 toggleGate 不得发 RPC 也不得进入 busy 状态
        overviewVm.toggleGate()
        assertNull(overviewVm.uiState.value.busyLabel)

        // 取消 testSingleNode 协程必须放行 CancellationException，不得把节点误写成 -1 写进 delayCache
        val job = launch(Dispatchers.IO) {
            proxyRepo.testSingleNode("HK-01")
        }
        delay(80L)
        job.cancel()
        job.join()
        assertNull("取消测速不得把正常节点误写为 -1", proxyRepo.delayCache.value["HK-01"])

        client.disconnect()
        client.close()
    }

    @Test
    fun updateAllProvidersSkipsUnsetPlaceholderProvidersWithoutFailing() = runBlocking {
        val server = FakePipeServer(TransportMode.UDS_DIRECT) { req, send ->
            when (req.method) {
                "hello" -> send("""{"v":1,"id":${req.id},"result":{"proto_ver":1,"daemon_ver":"8.2.0","caps":["mihomo_proxy"]}}""")
                "mihomo.proxy_http" -> {
                    val p = HelmJson.decodeFromJsonElement(
                        com.helm.app.core.proto.MihomoProxyHttpParams.serializer(),
                        req.params!!,
                    )
                    when {
                        p.method == "GET" && p.path == "/providers/proxies" -> {
                            val body = """
                                {
                                  "providers": {
                                    "2.备用地址": {"name":"2.备用地址","type":"Proxy","vehicleType":"HTTP","updatedAt":"0001-01-01T00:00:00Z","proxies":[]},
                                    "1.主要地址": {"name":"1.主要地址","type":"Proxy","vehicleType":"HTTP","updatedAt":"2027-01-01T21:00:00+08:00","proxies":[{"name":"JP-01","type":"Shadowsocks"}]},
                                    "3.额外地址": {"name":"3.额外地址","type":"Proxy","vehicleType":"HTTP","updatedAt":"0001-01-01T00:00:00Z","proxies":[]}
                                  }
                                }
                            """.trimIndent()
                            val escaped = JsonPrimitive(body).toString()
                            send("""{"v":1,"id":${req.id},"result":{"status":200,"headers":{},"body":$escaped}}""")
                        }
                        p.method == "PUT" && p.path.contains("1.") -> {
                            send("""{"v":1,"id":${req.id},"result":{"status":204,"headers":{},"body":""}}""")
                        }
                        p.method == "PUT" -> {
                            val errBody = JsonPrimitive("""{"message":"Proxy provider refresh failed"}""").toString()
                            send("""{"v":1,"id":${req.id},"result":{"status":503,"headers":{},"body":$errBody}}""")
                        }
                    }
                }
            }
        }
        val client = HelmRpcClient(
            primaryFactory = { server.openConnection() },
            fallbackFactory = null,
            ioDispatcher = Dispatchers.IO,
        )
        val proxyRepo = com.helm.app.data.ProxyRepository(MihomoGateway(client))
        val summary = proxyRepo.updateAllProviders()
        assertEquals(3, summary.total)
        assertEquals(1, summary.succeeded)
        assertTrue(summary.activeFailedNames.isEmpty())
        assertEquals(listOf("2.备用地址", "3.额外地址"), summary.skippedEmptyNames)

        client.disconnect()
        client.close()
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
