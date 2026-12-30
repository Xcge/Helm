package com.surfing.app.feature

import com.surfing.app.core.FakePipeServer
import com.surfing.app.core.ipc.MihomoGateway
import com.surfing.app.core.ipc.SurfRpcClient
import com.surfing.app.core.ipc.TransportMode
import com.surfing.app.core.proto.CoreState
import com.surfing.app.core.proto.CoreSwitchParams
import com.surfing.app.core.proto.FirewallPhase
import com.surfing.app.core.proto.GateState
import com.surfing.app.core.proto.MihomoProxyHttpParams
import com.surfing.app.core.proto.SurfJson
import com.surfing.app.data.DiagnosticsRepository
import com.surfing.app.data.ProxyMethodOption
import com.surfing.app.data.ProxyRepository
import com.surfing.app.data.StatusRepository
import com.surfing.app.feature.diagnostics.DiagnosticsViewModel
import com.surfing.app.feature.diagnostics.LogViewTab
import com.surfing.app.feature.nodes.NodesViewModel
import com.surfing.app.feature.overview.OverviewViewModel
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
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class FeatureViewModelsTest {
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
    fun overviewNodesAndDiagnosticsViewModelsDriveEndToEndState() = runBlocking {
        val gateState = AtomicReference("armed")
        val selectedNode = AtomicReference("🇭🇰 香港 IEPL 01")
        val clashMode = AtomicReference("rule")
        val surfdToml = AtomicReference(
            "[proxy]\nmethod = \"TPROXY\"\nmode = \"blacklist\"\n[routing]\nipv6 = true\n[network_control]\nenable = false\n",
        )

        val server = FakePipeServer(TransportMode.UDS_DIRECT) { req, send ->
            when (req.method) {
                "hello" -> send(
                    """{"v":1,"id":${req.id},"result":{"proto_ver":1,"daemon_ver":"8.0.0-alpha.1","caps":["tx_config","mihomo_proxy","events_stream","firewall_gate"]}}""",
                )
                "events.subscribe" -> {
                    send("""{"v":1,"id":${req.id},"result":{"subscribed":true}}""")
                    send(
                        """{"v":1,"event":"log.line","ts_ms":1735473600000,"payload":{"kind":"log_line","channel":"firewall","level":"INFO","line":"gate ready"}}""",
                    )
                }
                "status.get" -> send(
                    """{"v":1,"id":${req.id},"result":{"daemon_ver":"8.0.0-alpha.1","daemon_pid":100,"uptime_secs":3660,"core_state":"running","core_pid":14892,"core_rss_kb":39321,"firewall_phase":"ready","gate_state":"${gateState.get()}","proxy_method":"TPROXY","proxy_mode":"blacklist","ipv6_enabled":true,"wifi_bypassed":false,"manual_mode":false,"module_disabled":false}}""",
                )
                "network.wifi_status" -> send(
                    """{"v":1,"id":${req.id},"result":{"connected":true,"ssid":"ChinaNet-615","bssid":"88:94:7e:bf:a8:ef","wifi_bypassed":false,"network_control_enabled":false}}""",
                )
                "config.get" -> {
                    val escaped = JsonPrimitive(surfdToml.get()).toString()
                    send("""{"v":1,"id":${req.id},"result":{"target":"surfd","content":$escaped,"sha256":"abc"}}""")
                }
                "firewall.disarm" -> {
                    gateState.set("disarmed")
                    send("""{"v":1,"id":${req.id},"result":{"gate":"disarmed"}}""")
                }
                "firewall.check" -> send(
                    """{"v":1,"id":${req.id},"result":{"ok":true,"phase":"ready","gate":"armed","issues":[],"elapsed_ms":9}}""",
                )
                "firewall.repair" -> send(
                    """{"v":1,"id":${req.id},"result":{"repaired":false,"ok":true,"phase":"ready","gate":"armed","method":"TPROXY","issues_before":[],"warnings":[],"elapsed_ms":10}}""",
                )
                "config.audit" -> send(
                    """{"v":1,"id":${req.id},"result":{"ok":true,"surfd_warnings":[],"clash_findings":[],"port_mismatches":[],"has_external_ui":false,"insecure_controller_listen":false,"empty_secret":false}}""",
                )
                "logs.tail" -> send(
                    """{"v":1,"id":${req.id},"result":{"channel":"mihomo_error","lines":["err line 1","err line 2"],"truncated":false}}""",
                )
                "mihomo.proxy_http" -> {
                    val p = SurfJson.decodeFromJsonElement(MihomoProxyHttpParams.serializer(), req.params!!)
                    val (status, body) = when {
                        p.method == "GET" && p.path == "/proxies" -> 200 to
                            """{"proxies":{"GLOBAL":{"name":"GLOBAL","type":"Selector","all":["节点选择"]},"节点选择":{"name":"节点选择","type":"Selector","now":"${selectedNode.get()}","all":["🇭🇰 香港 IEPL 01","🇯🇵 日本 02","🇬🇧 英国超时"]},"🇭🇰 香港 IEPL 01":{"name":"🇭🇰 香港 IEPL 01","type":"Shadowsocks","history":[{"delay":85}]},"🇯🇵 日本 02":{"name":"🇯🇵 日本 02","type":"VLESS","history":[{"delay":42}]},"🇬🇧 英国超时":{"name":"🇬🇧 英国超时","type":"Trojan","history":[]}}}"""
                        p.method == "GET" && p.path == "/configs" -> 200 to """{"mode":"${clashMode.get()}"}"""
                        p.method == "GET" && p.path == "/providers/proxies" -> 200 to """{"providers":{}}"""
                        p.method == "PUT" && p.path.startsWith("/proxies/") -> {
                            selectedNode.set("🇯🇵 日本 02")
                            204 to ""
                        }
                        p.method == "GET" && p.path.startsWith("/group/") -> 200 to
                            """{"🇭🇰 香港 IEPL 01":90,"🇯🇵 日本 02":36}"""
                        else -> 200 to "{}"
                    }
                    val escaped = JsonPrimitive(body).toString()
                    send("""{"v":1,"id":${req.id},"result":{"status":$status,"headers":{},"body":$escaped}}""")
                }
            }
        }

        val client = SurfRpcClient(
            primaryFactory = { server.openConnection() },
            fallbackFactory = null,
            ioDispatcher = Dispatchers.IO,
        )
        val gateway = MihomoGateway(client)
        val statusRepo = StatusRepository(client)
        val proxyRepo = ProxyRepository(gateway)
        val diagRepo = DiagnosticsRepository(client, gateway)

        // 1. OverviewViewModel：加载状态与门控快切
        val overviewVm = OverviewViewModel(statusRepo, proxyRepo)
        waitUntil { overviewVm.uiState.value.status != null && overviewVm.uiState.value.primaryNodeName != null }
        assertEquals(CoreState.RUNNING, overviewVm.uiState.value.status?.coreState)
        assertEquals(ProxyMethodOption.TPROXY, overviewVm.uiState.value.activeMethod)
        assertEquals("🇭🇰 香港 IEPL 01", overviewVm.uiState.value.primaryNodeName)

        overviewVm.toggleGate()
        waitUntil { overviewVm.uiState.value.status?.gateState == GateState.DISARMED }
        assertFalse(overviewVm.uiState.value.isGateArmed)

        // 2. NodesViewModel：拉取可展开策略组、整组测速、按延迟排序、自定义锁定节点
        val nodesVm = NodesViewModel(proxyRepo)
        nodesVm.refresh()
        waitUntil { nodesVm.uiState.value.groups.isNotEmpty() }
        val firstGroup = nodesVm.uiState.value.groups.first()
        assertEquals("节点选择", firstGroup.name)

        nodesVm.testAllTargetGroups()
        waitUntil { !nodesVm.uiState.value.isTestingAny && nodesVm.uiState.value.delayOverrides.containsKey("🇯🇵 日本 02") }
        assertEquals(36, nodesVm.uiState.value.delayOverrides["🇯🇵 日本 02"])
        assertEquals(-1, nodesVm.uiState.value.delayOverrides["🇬🇧 英国超时"])

        nodesVm.toggleSortByDelay()
        val sortedNodes = nodesVm.uiState.value.nodesForGroup(nodesVm.uiState.value.groups.first())
        assertEquals("🇯🇵 日本 02", sortedNodes.first().name)
        assertEquals("🇬🇧 英国超时", sortedNodes.last().name)

        nodesVm.lockNode("节点选择", "🇯🇵 日本 02")
        waitUntil { nodesVm.uiState.value.groups.first().effectiveNodeName == "🇯🇵 日本 02" }

        // 3. DiagnosticsViewModel：巡检、审计、读取磁盘错误日志
        val diagVm = DiagnosticsViewModel(statusRepo, diagRepo)
        diagVm.runFirewallCheck()
        waitUntil { diagVm.uiState.value.fwCheck != null }
        assertTrue(diagVm.uiState.value.fwCheck!!.ok)
        assertEquals(FirewallPhase.READY, diagVm.uiState.value.fwCheck!!.phase)

        diagVm.runConfigAudit()
        waitUntil { diagVm.uiState.value.audit != null }
        assertTrue(diagVm.uiState.value.audit!!.ok)

        diagVm.selectLogTab(LogViewTab.MIHOMO_ERROR)
        waitUntil { diagVm.uiState.value.tailedLogs.isNotEmpty() }
        assertEquals(listOf("err line 2", "err line 1"), diagVm.uiState.value.tailedLogs)

        client.disconnect()
    }

    @Test
    fun diagnosticsViewModelHandlesCoreEnginesSwitchAndRollback() = runBlocking {
        val activeEngine = AtomicReference("mihomo")
        val failNextSwitch = AtomicReference(false)
        val eventSender = AtomicReference<((String) -> Unit)?>(null)

        val server = FakePipeServer(TransportMode.UDS_DIRECT) { req, send ->
            eventSender.set(send)
            when (req.method) {
                "hello" -> send(
                    """{"v":1,"id":${req.id},"result":{"proto_ver":1,"daemon_ver":"8.1.0","caps":["tx_config","mihomo_proxy","events_stream","firewall_gate","core_switch"]}}""",
                )
                "events.subscribe" -> send("""{"v":1,"id":${req.id},"result":{"subscribed":true}}""")
                "core.engines" -> {
                    val cur = activeEngine.get()
                    send(
                        """{"v":1,"id":${req.id},"result":{"active_engine":"$cur","switch_state":"idle","engines":[{"engine":"mihomo","bin_path":"/data/adb/box_bll/bin/clash","available":true,"active":${cur == "mihomo"},"size_bytes":63000000,"version":"Meta"},{"engine":"meow","bin_path":"/data/adb/box_bll/bin/meow","available":true,"active":${cur == "meow"},"size_bytes":17000000,"version":"v0.34.1"}]}}""",
                    )
                }
                "core.switch" -> {
                    val p = SurfJson.decodeFromJsonElement(CoreSwitchParams.serializer(), req.params!!)
                    val prev = activeEngine.get()
                    if (failNextSwitch.get()) {
                        send(
                            """{"v":1,"id":${req.id},"result":{"active_engine":"$prev","previous_engine":"$prev","core_pid":1001,"elapsed_ms":650,"rolled_back":true,"reason":"内置 DNS 探针超时"}}""",
                        )
                    } else {
                        activeEngine.set(p.targetEngine)
                        send(
                            """{"v":1,"id":${req.id},"result":{"active_engine":"${p.targetEngine}","previous_engine":"$prev","core_pid":2002,"elapsed_ms":380,"rolled_back":false}}""",
                        )
                    }
                }
            }
        }

        val client = SurfRpcClient(
            primaryFactory = { server.openConnection() },
            fallbackFactory = null,
            ioDispatcher = Dispatchers.IO,
        )
        val gateway = MihomoGateway(client)
        val statusRepo = StatusRepository(client)
        val diagRepo = DiagnosticsRepository(client, gateway)

        statusRepo.connectAndSubscribe()
        val diagVm = DiagnosticsViewModel(statusRepo, diagRepo)
        waitUntil { diagVm.uiState.value.coreEngines != null }
        assertTrue(diagVm.uiState.value.coreSwitchSupported)
        assertTrue(diagVm.uiState.value.isMeowAvailable)
        assertEquals("mihomo", diagVm.uiState.value.activeEngine)

        // 切至 meow 应先进入确认弹窗态，确认后切换成功
        diagVm.requestSwitchCore("meow")
        assertEquals("meow", diagVm.uiState.value.pendingSwitchTarget)
        diagVm.confirmSwitchCore()
        waitUntil { diagVm.uiState.value.activeEngine == "meow" && !diagVm.uiState.value.isSwitchingCore }
        assertEquals("meow-rs", diagVm.uiState.value.activeEngineLabel)

        // 切回 mihomo 无需二次确认，直接执行
        diagVm.requestSwitchCore("mihomo")
        assertEquals(null, diagVm.uiState.value.pendingSwitchTarget)
        waitUntil { diagVm.uiState.value.activeEngine == "mihomo" && !diagVm.uiState.value.isSwitchingCore }

        // 切换失败自动回滚应保留 mihomo 并记录回滚原因
        failNextSwitch.set(true)
        diagVm.requestSwitchCore("meow")
        diagVm.confirmSwitchCore()
        waitUntil { diagVm.uiState.value.lastCoreRollbackReason == "内置 DNS 探针超时" && !diagVm.uiState.value.isSwitchingCore }
        assertEquals("mihomo", diagVm.uiState.value.activeEngine)

        // 服务端异步推送 core.rolled_back 事件应更新回滚原因
        eventSender.get()?.invoke(
            """{"v":1,"event":"core.rolled_back","ts_ms":1735473600123,"payload":{"kind":"core_rolled_back","from":"meow","to":"mihomo","reason":"观察期崩溃 2 次"}}""",
        )
        waitUntil { diagVm.uiState.value.lastCoreRollbackReason?.contains("观察期崩溃 2 次") == true }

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
