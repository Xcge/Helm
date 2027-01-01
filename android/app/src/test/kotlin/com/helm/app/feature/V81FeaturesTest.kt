package com.helm.app.feature

import com.helm.app.core.FakePipeServer
import com.helm.app.core.ipc.MihomoConnectionItem
import com.helm.app.core.ipc.MihomoConnectionMetadata
import com.helm.app.core.ipc.MihomoDelayHistory
import com.helm.app.core.ipc.MihomoGateway
import com.helm.app.core.ipc.MihomoProxyItem
import com.helm.app.core.ipc.HelmRpcClient
import com.helm.app.core.ipc.TransportMode
import com.helm.app.core.proto.DynamicRuleAction
import com.helm.app.core.proto.DynamicRuleApplyParams
import com.helm.app.core.proto.DynamicRuleMatchType
import com.helm.app.core.proto.DynamicRuleRecord
import com.helm.app.core.proto.MihomoProxyHttpParams
import com.helm.app.core.proto.NeighborEntry
import com.helm.app.core.proto.HelmJson
import com.helm.app.data.AppFilterRepository
import com.helm.app.data.ConfigRepository
import com.helm.app.data.ConnectionResolver
import com.helm.app.data.ConnectionSourceKind
import com.helm.app.data.ConnectivityProbeRepository
import com.helm.app.data.ConnectivityProbeTarget
import com.helm.app.data.DynamicRuleRepository
import com.helm.app.data.GroupSelectionMode
import com.helm.app.data.InMemoryNodeDelayStore
import com.helm.app.data.InstalledAppMeta
import com.helm.app.data.NodeStabilityCalculator
import com.helm.app.data.ProxyRepository
import com.helm.app.data.StabilityLevel
import com.helm.app.data.StatusRepository
import com.helm.app.feature.nodes.NodesViewModel
import com.helm.app.feature.overview.OverviewViewModel
import com.helm.app.feature.rules.ConnectionFilter
import com.helm.app.feature.rules.RulesViewModel
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicInteger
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
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class V81FeaturesTest {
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
    fun nodeStabilityCalculatorCoversAllSixLevelsAndLowLatencyGuard() {
        fun hist(vararg delays: Int) = delays.map { MihomoDelayHistory(delay = it) }

        assertEquals(StabilityLevel.UNKNOWN, NodeStabilityCalculator.evaluate(emptyList()).level)
        assertEquals(StabilityLevel.SINGLE_OK, NodeStabilityCalculator.evaluate(hist(45)).level)

        // 低延迟 30ms <-> 42ms 虽然 CV~0.16，但峰谷差仅 12ms < 30ms，应保持「稳定」不误报
        assertEquals(StabilityLevel.STABLE, NodeStabilityCalculator.evaluate(hist(30, 42, 32, 40)).level)

        // 显著波动：峰谷差 >= 30ms 且 CV >= 0.15
        assertEquals(StabilityLevel.FLUCTUATING, NodeStabilityCalculator.evaluate(hist(60, 120, 65, 118)).level)

        // 不稳定：峰谷差 >= 250ms
        assertEquals(StabilityLevel.UNSTABLE, NodeStabilityCalculator.evaluate(hist(50, 320, 60, 70)).level)

        // 超时：最新一次失败（0 或 override -1）
        assertEquals(StabilityLevel.TIMEOUT, NodeStabilityCalculator.evaluate(hist(40, 42, 0)).level)
        assertEquals(StabilityLevel.TIMEOUT, NodeStabilityCalculator.evaluate(hist(40, 42), overrideDelayMs = -1).level)
    }

    @Test
    fun proxyRepositoryBuildsExpandableGroupsHidingLoadBalanceFallbackAndAppGroups() {
        val raw = mapOf(
            "总模式" to MihomoProxyItem(
                name = "总模式",
                type = "Selector",
                now = "ALL·日本地区",
                all = listOf("ALL·延迟最低", "ALL·负载均衡", "ALL·故障转移", "ALL·日本地区", "🌐 本机·本地直连"),
            ),
            "ALL·延迟最低" to MihomoProxyItem(
                name = "ALL·延迟最低",
                type = "URLTest",
                now = "Main：日本 01",
                all = listOf("Main：日本 01", "Main：日本 02"),
            ),
            "ALL·负载均衡" to MihomoProxyItem(
                name = "ALL·负载均衡",
                type = "LoadBalance",
                all = listOf("Main：日本 01"),
            ),
            "ALL·故障转移" to MihomoProxyItem(
                name = "ALL·故障转移",
                type = "Fallback",
                all = listOf("Main：日本 01"),
            ),
            "ALL·日本地区" to MihomoProxyItem(
                name = "ALL·日本地区",
                type = "Selector",
                now = "ALL·日本地区·自动",
                all = listOf("ALL·日本地区·自动", "Main：日本 01", "Main：日本 02"),
            ),
            "ALL·日本地区·自动" to MihomoProxyItem(
                name = "ALL·日本地区·自动",
                type = "URLTest",
                now = "Main：日本 02",
                all = listOf("Main：日本 01", "Main：日本 02"),
            ),
            "小红书" to MihomoProxyItem(
                name = "小红书",
                type = "Selector",
                now = "总模式",
                all = listOf("总模式", "🌐 本机·本地直连"),
            ),
            "🌐 本机·本地直连" to MihomoProxyItem(name = "🌐 本机·本地直连", type = "Direct"),
            "Main：日本 01" to MihomoProxyItem(
                name = "Main：日本 01",
                type = "VLESS",
                udp = true,
                history = listOf(MihomoDelayHistory(delay = 52), MihomoDelayHistory(delay = 55)),
            ),
            "Main：日本 02" to MihomoProxyItem(
                name = "Main：日本 02",
                type = "VLESS",
                udp = true,
                history = listOf(MihomoDelayHistory(delay = 38), MihomoDelayHistory(delay = 40)),
            ),
        )

        val (primary, groups) = ProxyRepository.buildExpandableGroups(raw)
        assertEquals("总模式", primary)
        assertEquals(listOf("ALL·延迟最低", "ALL·日本地区", "🌐 本机·本地直连"), groups.map { it.name })

        val jp = groups.first { it.name == "ALL·日本地区" }
        assertTrue(jp.isPrimaryActive)
        assertEquals(GroupSelectionMode.AUTO_OPTIMAL, jp.mode)
        assertEquals("ALL·日本地区·自动", jp.autoInnerGroupName)
        assertEquals("Main：日本 02", jp.effectiveNodeName)
        assertEquals(40, jp.effectiveDelayMs)
        // 内层 ·自动 不应重复出现在子节点列表中
        assertEquals(listOf("Main：日本 01", "Main：日本 02"), jp.nodes.map { it.name })

        val direct = groups.first { it.name == "🌐 本机·本地直连" }
        assertFalse(direct.canExpand)
        assertEquals(GroupSelectionMode.DIRECT, direct.mode)
    }

    @Test
    fun appFilterFixesMiuiop10022TruncationAndFlagsPermissionLimited() = runBlocking {
        // 模拟 12 个第三方应用 + 2 个系统应用，PackageManager 因 MIUIOP(10022) 仅返回 2 个
        val uidsJson = buildString {
            append("[")
            append("""{"package_name":"android","app_id":1000,"user_id":0,"effective_uid":1000,"is_system":true},""")
            append("""{"package_name":"com.miui.screenrecorder","app_id":10289,"user_id":0,"effective_uid":10289,"is_system":true}""")
            for (i in 1..12) {
                append(""",""")
                append("""{"package_name":"com.example.user$i","app_id":${10300 + i},"user_id":0,"effective_uid":${10300 + i},"is_system":false}""")
            }
            append("]")
        }

        val server = FakePipeServer(TransportMode.UDS_DIRECT) { req, send ->
            when (req.method) {
                "hello" -> send("""{"v":1,"id":${req.id},"result":{"proto_ver":1,"daemon_ver":"8.2.0","caps":["uid_system_flag"]}}""")
                "apps.list_uids" -> send("""{"v":1,"id":${req.id},"result":$uidsJson}""")
                "config.get" -> {
                    val isBlock = req.params.toString().contains("block_list")
                    val content = if (isBlock) "" else "[proxy]\nmode = \"blacklist\"\nuser_packages_list = []\ngid_list = []\n"
                    val escaped = JsonPrimitive(content).toString()
                    val target = if (isBlock) "block_list" else "helmd"
                    send("""{"v":1,"id":${req.id},"result":{"target":"$target","content":$escaped,"sha256":"s1"}}""")
                }
            }
        }
        val client = HelmRpcClient(
            primaryFactory = { server.openConnection() },
            fallbackFactory = null,
            ioDispatcher = Dispatchers.IO,
        )

        // 权限受限：PackageManager 仅返回 2 个应用
        val limitedRepo = AppFilterRepository(client) {
            mapOf(
                "com.example.user1" to InstalledAppMeta("用户应用1", isSystem = false),
                "com.example.user2" to InstalledAppMeta("用户应用2", isSystem = false),
            )
        }
        val limitedSnap = limitedRepo.loadSnapshot()
        assertTrue("应检测到 MIUIOP(10022) 权限受限", limitedSnap.pmPermissionLimited)
        val visibleUserApps = limitedSnap.apps.filter { !it.isSystem }
        assertEquals("全部 12 个第三方应用必须完整可见而非仅剩 2 个", 12, visibleUserApps.size)
        assertEquals("com.example.user3", visibleUserApps.first { it.packageName == "com.example.user3" }.label)

        // 开启权限后：PackageManager 返回完整中文名，提示横幅自动消失
        val grantedRepo = AppFilterRepository(client) {
            (1..12).associate { i ->
                "com.example.user$i" to InstalledAppMeta("中文应用$i", isSystem = false)
            }
        }
        val grantedSnap = grantedRepo.loadSnapshot()
        assertFalse("授权后不应再提示权限受限", grantedSnap.pmPermissionLimited)
        assertEquals("中文应用3", grantedSnap.apps.first { it.packageName == "com.example.user3" }.label)

        client.disconnect()
    }

    @Test
    fun connectionResolverClassifiesLocalAppHotspotAndSystemAndExtractsRootDomain() {
        val appLabels = mapOf("com.xingin.xhs" to "小红书")
        val neighbors = mapOf(
            "192.168.43.88" to NeighborEntry("192.168.43.88", "aa:bb:cc:dd:e4:9a", "ap0", "REACHABLE"),
        )
        val localIps = setOf("127.0.0.1", "192.168.1.100")

        // L1 本机应用
        val localConn = ConnectionResolver.resolve(
            item = MihomoConnectionItem(
                id = "c1",
                rule = "MATCH",
                chains = listOf("Main：日本 02", "ALL·日本地区", "总模式"),
                metadata = MihomoConnectionMetadata(
                    host = "edith.xiaohongshu.com",
                    destinationIP = "1.2.3.4",
                    destinationPort = "443",
                    sourceIP = "192.168.1.100",
                    processPath = "/data/app/com.xingin.xhs",
                ),
            ),
            appLabelMap = appLabels,
            neighborsByIp = neighbors,
            localIps = localIps,
        )
        assertEquals(ConnectionSourceKind.LOCAL_APP, localConn.source.kind)
        assertEquals("小红书", localConn.source.label)
        assertEquals("com.xingin.xhs", localConn.source.subLabel)
        assertFalse(localConn.isDirect)
        assertEquals("xiaohongshu.com", localConn.rootDomainTarget)

        // L2 热点外部设备
        val hotspotConn = ConnectionResolver.resolve(
            item = MihomoConnectionItem(
                id = "c2",
                rule = "RuleSet",
                rulePayload = "CN_域",
                chains = listOf("🌐 本机·本地直连"),
                metadata = MihomoConnectionMetadata(
                    host = "api.installer.xiaomi.com",
                    destinationIP = "110.43.1.1",
                    destinationPort = "443",
                    sourceIP = "192.168.43.88",
                    processPath = "",
                ),
            ),
            appLabelMap = appLabels,
            neighborsByIp = neighbors,
            localIps = localIps,
        )
        assertEquals(ConnectionSourceKind.EXTERNAL_DEVICE, hotspotConn.source.kind)
        assertEquals("热点设备 · E4:9A", hotspotConn.source.label)
        assertEquals("aa:bb:cc:dd:e4:9a", hotspotConn.source.mac)
        assertEquals("192.168.43.88", hotspotConn.source.deviceIpv4)
        assertTrue(hotspotConn.source.subLabel.orEmpty().contains("192.168.43.88"))
        assertTrue(hotspotConn.source.subLabel.orEmpty().contains("ap0"))
        assertTrue(hotspotConn.isDirect)
        assertEquals("xiaomi.com", hotspotConn.rootDomainTarget)

        // L3 系统 / 未知兜底 & 多段公共后缀
        val sysConn = ConnectionResolver.resolve(
            item = MihomoConnectionItem(
                id = "c3",
                metadata = MihomoConnectionMetadata(
                    host = "sub.news.sina.com.cn",
                    destinationIP = "2.2.2.2",
                    destinationPort = "443",
                    sourceIP = "127.0.0.1",
                    processPath = "/system/bin/dnsmasq",
                ),
            ),
            appLabelMap = appLabels,
            neighborsByIp = neighbors,
            localIps = localIps,
        )
        assertEquals(ConnectionSourceKind.SYSTEM_UNKNOWN, sysConn.source.kind)
        assertEquals("系统 · dnsmasq", sysConn.source.label)
        assertEquals("sina.com.cn", sysConn.rootDomainTarget)
        assertNull(ConnectionResolver.extractRootDomain("192.168.1.1"))
    }

    @Test
    fun connectionResolverMergesIpv6HotspotByMacCompactsFallbackAndAppliesAlias() {
        val neighborsList = listOf(
            NeighborEntry("10.30.49.166", "f6:90:33:3d:5b:55", "wlan2", "REACHABLE"),
            NeighborEntry("2408:8463:6100:124e:90c9:5515:5065:8dd9", "f6:90:33:3d:5b:55", "wlan2", "REACHABLE"),
            NeighborEntry("fe80::14e1:775f:6bac:6707", "f6:90:33:3d:5b:55", "wlan2", "STALE"),
        )
        val neighborsByIp = ConnectionResolver.indexNeighborsByIp(neighborsList)
        val ipv4ByMac = ConnectionResolver.buildIpv4ByMac(neighborsList)
        val localIps = setOf("127.0.0.1", "10.30.49.192")

        // 同 MAC 的长 IPv6 连接：主标题简洁归并，且自动关联到同设备 IPv4
        val v6Conn = ConnectionResolver.resolve(
            item = MihomoConnectionItem(
                id = "v6-1",
                metadata = MihomoConnectionMetadata(
                    host = "api.github.com",
                    destinationIP = "140.82.114.6",
                    destinationPort = "443",
                    sourceIP = "2408:8463:6100:124e:90c9:5515:5065:8dd9",
                ),
            ),
            appLabelMap = emptyMap(),
            neighborsByIp = neighborsByIp,
            localIps = localIps,
            ipv4ByMac = ipv4ByMac,
        )
        assertEquals(ConnectionSourceKind.EXTERNAL_DEVICE, v6Conn.source.kind)
        assertEquals("热点设备 · 5B:55", v6Conn.source.label)
        assertFalse(v6Conn.source.label.contains("2408:8463"))
        assertEquals("f6:90:33:3d:5b:55", v6Conn.source.mac)
        assertEquals("wlan2", v6Conn.source.iface)
        assertEquals("10.30.49.166", v6Conn.source.deviceIpv4)

        // 未命中邻居表时的长 IPv6 兜底：紧凑缩略不顶爆主标题
        val unknownV6Conn = ConnectionResolver.resolve(
            item = MihomoConnectionItem(
                id = "v6-miss",
                metadata = MihomoConnectionMetadata(
                    host = "example.com",
                    destinationIP = "93.184.216.34",
                    destinationPort = "443",
                    sourceIP = "2408:8463:6100:124e:90c9:5515:5065:8dd9",
                ),
            ),
            appLabelMap = emptyMap(),
            neighborsByIp = emptyMap(),
            localIps = localIps,
        )
        assertEquals(ConnectionSourceKind.EXTERNAL_DEVICE, unknownV6Conn.source.kind)
        assertEquals("热点设备 · IPv6 (..8dd9)", unknownV6Conn.source.label)

        // 按 MAC 绑定备注名后，同 MAC 的 IPv4 和 IPv6 连接全部优先显示备注名
        val aliases = mapOf("f6:90:33:3d:5b:55" to "MacBook Air")
        val aliasedV4 = ConnectionResolver.resolve(
            item = MihomoConnectionItem(
                id = "v4-alias",
                metadata = MihomoConnectionMetadata(
                    host = "apple.com",
                    destinationIP = "17.253.144.10",
                    destinationPort = "443",
                    sourceIP = "10.30.49.166",
                ),
            ),
            appLabelMap = emptyMap(),
            neighborsByIp = neighborsByIp,
            localIps = localIps,
            deviceAliasesByMac = aliases,
            ipv4ByMac = ipv4ByMac,
        )
        val aliasedV6 = ConnectionResolver.resolve(
            item = MihomoConnectionItem(
                id = "v6-alias",
                metadata = MihomoConnectionMetadata(
                    host = "apple.com",
                    destinationIP = "17.253.144.10",
                    destinationPort = "443",
                    sourceIP = "fe80::14e1:775f:6bac:6707",
                ),
            ),
            appLabelMap = emptyMap(),
            neighborsByIp = neighborsByIp,
            localIps = localIps,
            deviceAliasesByMac = aliases,
            ipv4ByMac = ipv4ByMac,
        )
        assertEquals("MacBook Air", aliasedV4.source.label)
        assertEquals("MacBook Air", aliasedV4.source.customAlias)
        assertEquals("MacBook Air", aliasedV6.source.label)
        assertEquals("10.30.49.166", aliasedV6.source.deviceIpv4)
    }

    @Test
    fun rulesViewModelDrivesDynamicRuleSwitchUndoAndResetEndToEnd() = runBlocking {
        val records = CopyOnWriteArrayList<DynamicRuleRecord>()

        val server = FakePipeServer(TransportMode.UDS_DIRECT) { req, send ->
            when (req.method) {
                "hello" -> send("""{"v":1,"id":${req.id},"result":{"proto_ver":1,"daemon_ver":"8.2.0","caps":["dynamic_rules"]}}""")
                "network.neighbors" -> send("""{"v":1,"id":${req.id},"result":{"entries":[]}}""")
                "mihomo.proxy_http" -> {
                    val p = HelmJson.decodeFromJsonElement(MihomoProxyHttpParams.serializer(), req.params!!)
                    val body = when {
                        p.method == "GET" && p.path == "/connections" ->
                            """{"downloadTotal":2048,"uploadTotal":1024,"connections":[{"id":"conn_1","upload":100,"download":200,"rule":"MATCH","rulePayload":"","chains":["Main：日本 02","总模式"],"metadata":{"host":"edith.xiaohongshu.com","destinationIP":"1.2.3.4","destinationPort":"443","sourceIP":"127.0.0.1","processPath":"com.xingin.xhs"}}]}"""
                        else -> "{}"
                    }
                    val escaped = JsonPrimitive(body).toString()
                    send("""{"v":1,"id":${req.id},"result":{"status":200,"headers":{},"body":$escaped}}""")
                }
                "rules.dynamic_list" -> {
                    val payload = HelmJson.encodeToString(
                        com.helm.app.core.proto.DynamicRuleListResult.serializer(),
                        com.helm.app.core.proto.DynamicRuleListResult(
                            entries = records.toList(),
                            directCount = records.count { it.newAction == DynamicRuleAction.DIRECT },
                            proxyCount = records.count { it.newAction == DynamicRuleAction.PROXY },
                        ),
                    )
                    send("""{"v":1,"id":${req.id},"result":$payload}""")
                }
                "rules.dynamic_apply" -> {
                    val p = HelmJson.decodeFromJsonElement(DynamicRuleApplyParams.serializer(), req.params!!)
                    val rec = DynamicRuleRecord(
                        id = "dr_${records.size + 1}",
                        tsMs = 1767070000000L,
                        active = true,
                        sourceLabel = p.sourceLabel,
                        matchType = p.matchType,
                        target = p.target,
                        prevAction = p.prevAction,
                        newAction = p.action,
                        prevRule = p.prevRule,
                        ruleLine = "${p.matchType.wireLabel},${p.target}",
                    )
                    records.add(rec)
                    val resJson = HelmJson.encodeToString(
                        com.helm.app.core.proto.DynamicRuleApplyResult.serializer(),
                        com.helm.app.core.proto.DynamicRuleApplyResult(rec, reloaded = true, closedConns = 1),
                    )
                    send("""{"v":1,"id":${req.id},"result":$resJson}""")
                }
                "rules.dynamic_undo" -> {
                    records.removeAt(0)
                    send("""{"v":1,"id":${req.id},"result":{"undone_id":"dr_1","reloaded":true,"closed_conns":1}}""")
                }
                "rules.dynamic_reset" -> {
                    val cleared = records.size
                    records.clear()
                    send("""{"v":1,"id":${req.id},"result":{"cleared_count":$cleared,"reloaded":true,"closed_conns":0}}""")
                }
                "rules.dynamic_promote" -> {
                    val removed = records.removeAt(0)
                    send(
                        """{"v":1,"id":${req.id},"result":{"promoted_id":"${removed.id}","rule_line":"${removed.ruleLine}","action":"DIRECT","target_file":"permanent_direct.list","reloaded":true,"closed_conns":1}}""",
                    )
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
            appFilterRepo = AppFilterRepository(client) { emptyMap() },
            configRepo = ConfigRepository(client, gateway),
            statusRepo = StatusRepository(client),
            dynamicRuleRepo = DynamicRuleRepository(client, gateway) { setOf("127.0.0.1") },
        )

        vm.refreshConnections()
        waitUntil { vm.uiState.value.activeConnections.size == 1 }
        val conn = vm.uiState.value.activeConnections.first()
        assertFalse(conn.isDirect)

        // 1. 一键改为直连
        vm.switchConnectionRule(conn, DynamicRuleAction.DIRECT, DynamicRuleMatchType.DOMAIN, "edith.xiaohongshu.com")
        waitUntil { vm.uiState.value.dynamicRecords.size == 1 && vm.uiState.value.busyAction == null }
        assertEquals(1, vm.uiState.value.dynamicDirectCount)

        // 2. 单条撤销
        vm.undoDynamicRule("dr_1")
        waitUntil { vm.uiState.value.dynamicRecords.isEmpty() && vm.uiState.value.busyAction == null }

        // 3. 再加一条并永久保存 -> 自动从临时变更列表移除
        vm.switchConnectionRule(conn, DynamicRuleAction.DIRECT, DynamicRuleMatchType.DOMAIN, "edith.xiaohongshu.com")
        waitUntil { vm.uiState.value.dynamicRecords.size == 1 && vm.uiState.value.busyAction == null }
        val promoteId = vm.uiState.value.dynamicRecords.first().id
        vm.promoteDynamicRule(promoteId)
        waitUntil { vm.uiState.value.dynamicRecords.isEmpty() && vm.uiState.value.busyAction == null }

        // 4. 再加一条并一键恢复全部
        vm.switchConnectionRule(conn, DynamicRuleAction.DIRECT, DynamicRuleMatchType.DOMAIN_SUFFIX, "xiaohongshu.com")
        waitUntil { vm.uiState.value.dynamicRecords.size == 1 && vm.uiState.value.busyAction == null }
        vm.confirmResetDynamicRules()
        waitUntil { vm.uiState.value.dynamicRecords.isEmpty() && vm.uiState.value.busyAction == null }

        client.disconnect()
    }

    @Test
    fun nodesDelayTimeoutIsSilentAndPersistsAcrossRestartsAndSyncsToOverview() = runBlocking {
        val store = InMemoryNodeDelayStore(mapOf("Main：香港 01" to 48))

        val server = FakePipeServer(TransportMode.UDS_DIRECT) { req, send ->
            when (req.method) {
                "hello" -> send("""{"v":1,"id":${req.id},"result":{"proto_ver":1,"daemon_ver":"8.2.0","caps":["mihomo_proxy"]}}""")
                "events.subscribe" -> send("""{"v":1,"id":${req.id},"result":{"subscribed":true}}""")
                "status.get" -> send(
                    """{"v":1,"id":${req.id},"result":{"daemon_ver":"8.2.0","daemon_pid":100,"uptime_secs":60,"core_state":"running","core_pid":200,"core_rss_kb":20480,"firewall_phase":"ready","gate_state":"armed","proxy_method":"TPROXY","proxy_mode":"blacklist","ipv6_enabled":true,"wifi_bypassed":false,"manual_mode":false,"module_disabled":false}}""",
                )
                "network.wifi_status" -> send(
                    """{"v":1,"id":${req.id},"result":{"connected":true,"ssid":"Home","bssid":null,"wifi_bypassed":false,"network_control_enabled":false}}""",
                )
                "config.get" -> send("""{"v":1,"id":${req.id},"result":{"target":"helmd","content":"[network_control]\nenable = false\n","sha256":"s1"}}""")
                "mihomo.proxy_http" -> {
                    val p = HelmJson.decodeFromJsonElement(MihomoProxyHttpParams.serializer(), req.params!!)
                    val (status, body) = when {
                        p.method == "GET" && p.path == "/proxies" -> 200 to
                            """{"proxies":{"总模式":{"name":"总模式","type":"Selector","now":"ALL·香港地区","all":["ALL·香港地区","ALL·超时地区"]},"ALL·香港地区":{"name":"ALL·香港地区","type":"Selector","now":"Main：香港 01","all":["Main：香港 01"]},"ALL·超时地区":{"name":"ALL·超时地区","type":"Selector","now":"Main：超时 01","all":["Main：超时 01"]},"Main：香港 01":{"name":"Main：香港 01","type":"VLESS","history":[]},"Main：超时 01":{"name":"Main：超时 01","type":"VLESS","history":[]}}}"""
                        p.method == "GET" && p.path == "/configs" -> 200 to """{"mode":"rule"}"""
                        p.method == "GET" && p.path == "/providers/proxies" -> 200 to """{"providers":{}}"""
                        p.method == "GET" && p.path.startsWith("/group/") && p.path.contains("%E8%B6%85%E6%97%B6") ->
                            504 to """{"message":"An error occurred in the delay test"}"""
                        p.method == "GET" && p.path.startsWith("/proxies/") ->
                            200 to """{"delay":39}"""
                        else -> 200 to "{}"
                    }
                    val escaped = JsonPrimitive(body).toString()
                    send("""{"v":1,"id":${req.id},"result":{"status":$status,"headers":{},"body":$escaped}}""")
                }
            }
        }

        val client = HelmRpcClient(
            primaryFactory = { server.openConnection() },
            fallbackFactory = null,
            ioDispatcher = Dispatchers.IO,
        )
        val gateway = MihomoGateway(client)
        val proxyRepo = ProxyRepository(gateway, store)
        val statusRepo = StatusRepository(client)

        val nodesVm = NodesViewModel(proxyRepo)
        // 启动即保留持久化延迟
        assertEquals(48, nodesVm.uiState.value.delayOverrides["Main：香港 01"])
        nodesVm.refresh()
        waitUntil { nodesVm.uiState.value.groups.size == 2 }

        // 整组 HTTP 504 超时：必须静默不发 Toast，且保留其他组已有延迟
        val receivedToasts = CopyOnWriteArrayList<String>()
        val collectJob = launch {
            nodesVm.messages.collect { receivedToasts.add(it) }
        }
        nodesVm.testGroup("ALL·超时地区")
        waitUntil { !nodesVm.uiState.value.isTestingAny && nodesVm.uiState.value.delayOverrides["Main：超时 01"] == -1 }
        delay(80L)
        assertTrue("节点/整组超时不应弹出提醒 Toast，实际：$receivedToasts", receivedToasts.isEmpty())
        assertEquals("其他节点延迟必须保留", 48, nodesVm.uiState.value.delayOverrides["Main：香港 01"])
        collectJob.cancel()

        // 总览页读取共享持久延迟 + 实时同步单节点测速更新
        val probeCalls = AtomicInteger(0)
        val connectivityRepo = ConnectivityProbeRepository { target ->
            probeCalls.incrementAndGet()
            when (target) {
                ConnectivityProbeTarget.HUAWEI -> 22
                ConnectivityProbeTarget.GOOGLE -> 108
                ConnectivityProbeTarget.CLOUDFLARE -> 86
            }
        }
        val overviewVm = OverviewViewModel(statusRepo, proxyRepo, connectivityRepo)
        waitUntil { overviewVm.uiState.value.primaryNodeName == "Main：香港 01" }
        assertEquals(48, overviewVm.uiState.value.primaryNodeDelayMs)

        // 节点页单测更新延迟后，总览页自动同步为 39ms
        nodesVm.testSingleNode("Main：香港 01")
        waitUntil { overviewVm.uiState.value.primaryNodeDelayMs == 39 }

        // 前台启动三探针探测并可立即停止
        overviewVm.startConnectivityPolling(intervalMs = 60_000L)
        waitUntil {
            overviewVm.uiState.value.connectivityProbes.all { it.delayMs != null }
        }
        val byTarget = overviewVm.uiState.value.connectivityProbes.associate { it.target to it.delayMs }
        assertEquals(22, byTarget[ConnectivityProbeTarget.HUAWEI])
        assertEquals(108, byTarget[ConnectivityProbeTarget.GOOGLE])
        assertEquals(86, byTarget[ConnectivityProbeTarget.CLOUDFLARE])
        overviewVm.stopConnectivityPolling()
        val callsAfterStop = probeCalls.get()
        delay(80L)
        assertEquals(callsAfterStop, probeCalls.get())

        client.disconnect()
    }

    @Test
    fun connectionFiltersExcludeLocalAppAndTrackUnknownConnectionsSeparately() {
        assertEquals(
            listOf(
                ConnectionFilter.ALL,
                ConnectionFilter.PROXY,
                ConnectionFilter.DIRECT,
                ConnectionFilter.HOTSPOT,
                ConnectionFilter.UNKNOWN,
            ),
            ConnectionFilter.entries,
        )
        val hotspotConn = ConnectionResolver.resolve(
            item = MihomoConnectionItem(
                id = "h1",
                chains = listOf("Main：日本 01"),
                metadata = MihomoConnectionMetadata(
                    host = "example.com",
                    destinationPort = "443",
                    sourceIP = "192.168.43.10",
                ),
            ),
            appLabelMap = emptyMap(),
            neighborsByIp = emptyMap(),
            localIps = setOf("127.0.0.1", "192.168.1.2"),
        )
        val unknownConn = ConnectionResolver.resolve(
            item = MihomoConnectionItem(
                id = "u1",
                chains = listOf("DIRECT"),
                metadata = MihomoConnectionMetadata(
                    host = "cn.example.com",
                    destinationPort = "443",
                    sourceIP = "127.0.0.1",
                    processPath = "",
                ),
            ),
            appLabelMap = emptyMap(),
            neighborsByIp = emptyMap(),
            localIps = setOf("127.0.0.1", "192.168.1.2"),
        )
        val state = com.helm.app.feature.rules.RulesUiState(
            activeConnections = listOf(hotspotConn, unknownConn),
            connectionFilter = ConnectionFilter.ALL,
        )
        assertEquals(1, state.unknownConnectionsCount)
        assertEquals(1, state.hotspotConnectionsCount)
        assertEquals(2, state.filteredConnections.size)

        val unknownOnly = state.copy(connectionFilter = ConnectionFilter.UNKNOWN)
        assertEquals(listOf("u1"), unknownOnly.filteredConnections.map { it.id })

        val dnsConn = ConnectionResolver.resolve(
            item = MihomoConnectionItem(
                id = "d1",
                chains = listOf("🌐 DNS_Hijack"),
                metadata = MihomoConnectionMetadata(
                    destinationIP = "2606:4700:4700::1111",
                    destinationPort = "53",
                    sourceIP = "2408:8462::10",
                ),
            ),
            appLabelMap = emptyMap(),
            neighborsByIp = emptyMap(),
            localIps = setOf("127.0.0.1", "192.168.1.2"),
        )
        assertTrue(dnsConn.isDnsHijack)
        assertFalse(dnsConn.isDirect)
        val withDns = state.copy(
            activeConnections = listOf(hotspotConn, unknownConn, dnsConn),
            connectionFilter = ConnectionFilter.PROXY,
        )
        assertEquals(listOf("h1"), withDns.filteredConnections.map { it.id })
    }

    @Test
    fun minimalTestTargetsDeduplicatesAndHistoryTimestampOverridesStaleCache() = runBlocking {
        val n1 = com.helm.app.data.ProxyNodeUi("Main：日本 01", "VLESS", 50, true)
        val n2 = com.helm.app.data.ProxyNodeUi("Main：香港 01", "VLESS", 40, true)
        val allGroup = com.helm.app.data.ExpandableGroupUi(
            name = "ALL·延迟最低",
            type = "URLTest",
            isPrimaryActive = true,
            isSelectable = false,
            mode = GroupSelectionMode.AUTO_OPTIMAL,
            autoInnerGroupName = null,
            effectiveNodeName = "Main：香港 01",
            effectiveDelayMs = 40,
            canExpand = true,
            nodes = listOf(n1, n2),
        )
        val jpGroup = allGroup.copy(name = "ALL·日本地区", isPrimaryActive = false, nodes = listOf(n1))
        val hkGroup = allGroup.copy(name = "ALL·香港地区", isPrimaryActive = false, nodes = listOf(n2))

        // 未展开任何组时：仅测 ALL·延迟最低 1 次即可覆盖全机场节点，不重复轰炸地区组
        val targets = NodesViewModel.selectMinimalTestTargets(listOf(allGroup, jpGroup, hkGroup), emptySet())
        assertEquals(listOf("ALL·延迟最低"), targets.map { it.name })

        // 仅展开单个地区组时：只测该地区组
        val expandedTargets = NodesViewModel.selectMinimalTestTargets(listOf(allGroup, jpGroup, hkGroup), setOf("ALL·日本地区"))
        assertEquals(listOf("ALL·日本地区"), expandedTargets.map { it.name })

        // 验证时间戳对比吸收 Mihomo 更新的后台 health-check + ConnectivityProbeRepository 经 MihomoGateway 测三探针
        val server = FakePipeServer(TransportMode.UDS_DIRECT) { req, send ->
            when (req.method) {
                "hello" -> send("""{"v":1,"id":${req.id},"result":{"proto_ver":1,"daemon_ver":"8.2.0","caps":["mihomo_proxy"]}}""")
                "mihomo.proxy_http" -> {
                    val p = HelmJson.decodeFromJsonElement(MihomoProxyHttpParams.serializer(), req.params!!)
                    val body = when {
                        p.method == "GET" && p.path == "/proxies" ->
                            """{"proxies":{"总模式":{"name":"总模式","type":"Selector","now":"Main：日本 01","all":["Main：日本 01","Main：香港 01"]},"Main：日本 01":{"name":"Main：日本 01","type":"VLESS","history":[{"time":"2026-12-30T14:00:00+08:00","delay":46}]},"Main：香港 01":{"name":"Main：香港 01","type":"VLESS","history":[{"time":"2026-12-30T12:00:00+08:00","delay":999}]}}}"""
                        p.method == "GET" && p.path == "/configs" -> """{"mode":"rule"}"""
                        p.method == "GET" && p.path == "/providers/proxies" -> """{"providers":{}}"""
                        p.method == "GET" && p.path.contains("hicloud.com") -> """{"delay":26}"""
                        p.method == "GET" && p.path.contains("gstatic.com") -> """{"delay":118}"""
                        p.method == "GET" && p.path.contains("cloudflare.com") -> """{"delay":94}"""
                        else -> "{}"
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
        val staleTs = java.time.OffsetDateTime.parse("2026-12-30T13:00:00+08:00").toInstant().toEpochMilli()
        val store = InMemoryNodeDelayStore(
            initial = mapOf("Main：日本 01" to 1800, "Main：香港 01" to 38),
            initialTimestamps = mapOf("Main：日本 01" to staleTs, "Main：香港 01" to staleTs),
        )
        val proxyRepo = ProxyRepository(gateway, store)
        proxyRepo.fetchSnapshot()
        // 日本 01 的 history 时间（14:00）晚于本地缓存（13:00），自动吸收 46ms；香港 01 的 history（12:00）早于本地（13:00），保留 38ms
        assertEquals(46, proxyRepo.delayCache.value["Main：日本 01"])
        assertEquals(38, proxyRepo.delayCache.value["Main：香港 01"])

        val probeRepo = ConnectivityProbeRepository(gateway = gateway)
        val probed = probeRepo.probeAll(
            primaryProxyName = "总模式",
            directProxyName = "🌐 本机·本地直连",
            coreRunning = true,
        ) { _, _ -> }
        assertEquals(26, probed[ConnectivityProbeTarget.HUAWEI])
        assertEquals(118, probed[ConnectivityProbeTarget.GOOGLE])
        assertEquals(94, probed[ConnectivityProbeTarget.CLOUDFLARE])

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
