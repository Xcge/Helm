package com.helm.app.tile

import android.service.quicksettings.Tile
import com.helm.app.core.FakePipeServer
import com.helm.app.core.ipc.HelmRpcClient
import com.helm.app.core.ipc.TransportMode
import com.helm.app.core.proto.CoreState
import com.helm.app.core.proto.FirewallPhase
import com.helm.app.core.proto.GateState
import com.helm.app.core.proto.StatusSnapshot
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class HelmTileServiceTest {
    private fun baseStatus(
        coreState: CoreState = CoreState.RUNNING,
        firewallPhase: FirewallPhase = FirewallPhase.READY,
        gateState: GateState = GateState.ARMED,
        proxyMethod: String = "TPROXY",
        proxyMode: String = "blacklist",
        wifiBypassed: Boolean = false,
    ): StatusSnapshot = StatusSnapshot(
        daemonVer = "8.2.0",
        daemonPid = 1001,
        uptimeSecs = 120L,
        coreState = coreState,
        firewallPhase = firewallPhase,
        gateState = gateState,
        proxyMethod = proxyMethod,
        proxyMode = proxyMode,
        ipv6Enabled = true,
        wifiBypassed = wifiBypassed,
        manualMode = false,
        moduleDisabled = false,
    )

    @Test
    fun computePresentationUsesResolvedMethodLabelIncludingTun() {
        val unavailable = HelmTileService.computePresentation(null)
        assertEquals(Tile.STATE_UNAVAILABLE, unavailable.tileState)
        assertEquals("未连接 helmd", unavailable.subtitle)

        val tunRunning = HelmTileService.computePresentation(
            baseStatus(
                gateState = GateState.UNKNOWN,
                proxyMethod = "TPROXY",
                proxyMode = "core",
            ),
        )
        assertEquals(Tile.STATE_ACTIVE, tunRunning.tileState)
        assertEquals("TUN · 运行中", tunRunning.subtitle)

        val redirectFallback = HelmTileService.computePresentation(
            baseStatus(
                proxyMethod = "REDIRECT_FALLBACK",
                proxyMode = "blacklist",
            ),
        )
        assertEquals(Tile.STATE_ACTIVE, redirectFallback.tileState)
        assertEquals("REDIRECT · 运行中", redirectFallback.subtitle)

        val disarmed = HelmTileService.computePresentation(
            baseStatus(gateState = GateState.DISARMED),
        )
        assertEquals(Tile.STATE_INACTIVE, disarmed.tileState)
        assertEquals("已暂停（门控直连）", disarmed.subtitle)

        val wifiBypassed = HelmTileService.computePresentation(
            baseStatus(wifiBypassed = true),
        )
        assertEquals(Tile.STATE_INACTIVE, wifiBypassed.tileState)
        assertEquals("Wi-Fi 旁路直连", wifiBypassed.subtitle)
    }

    @Test
    fun executeToggleInTunModeDisablesFirewallAndStopsServiceWithoutDisarm() = runBlocking {
        val calledMethods = CopyOnWriteArrayList<String>()
        val running = AtomicBoolean(true)

        val server = FakePipeServer(TransportMode.UDS_DIRECT) { req, send ->
            calledMethods.add(req.method)
            when (req.method) {
                "hello" -> send(
                    """{"v":1,"id":${req.id},"result":{"proto_ver":1,"daemon_ver":"8.2.0","caps":["firewall_gate"]}}""",
                )
                "status.get" -> {
                    val core = if (running.get()) "running" else "stopped"
                    val fw = if (running.get()) "ready" else "stopped"
                    send(
                        """{"v":1,"id":${req.id},"result":{"daemon_ver":"8.2.0","daemon_pid":1001,"uptime_secs":60,"core_state":"$core","firewall_phase":"$fw","gate_state":"unknown","proxy_method":"TPROXY","proxy_mode":"core","ipv6_enabled":true,"wifi_bypassed":false,"manual_mode":false,"module_disabled":false}}""",
                    )
                }
                "firewall.disable" -> send("""{"v":1,"id":${req.id},"result":{"ok":true}}""")
                "service.stop" -> {
                    running.set(false)
                    send("""{"v":1,"id":${req.id},"result":{"ok":true}}""")
                }
                else -> send(
                    """{"v":1,"id":${req.id},"error":{"code":"E_INTERNAL","message":"unexpected ${req.method}"}}""",
                )
            }
        }

        val client = HelmRpcClient(
            primaryFactory = { server.openConnection() },
            fallbackFactory = null,
            ioDispatcher = Dispatchers.IO,
        )
        try {
            val result = HelmTileService.executeToggle(client)
            assertNotNull(result)
            assertEquals(CoreState.STOPPED, result!!.coreState)
            assertEquals(FirewallPhase.STOPPED, result.firewallPhase)
            assertFalse("TUN 模式绝不能调用 firewall.disarm", calledMethods.contains("firewall.disarm"))
            val disableIdx = calledMethods.indexOf("firewall.disable")
            val stopIdx = calledMethods.indexOf("service.stop")
            assertTrue("应先 firewall.disable 再 service.stop", disableIdx in 0 until stopIdx)
        } finally {
            client.disconnect()
            client.close()
        }
    }

    @Test
    fun executeToggleInWifiBypassCallsBypassDisableAndBusinessErrorPreservesRealStatus() = runBlocking {
        val calledMethods = CopyOnWriteArrayList<String>()
        val wifiBypassed = AtomicBoolean(true)

        val server = FakePipeServer(TransportMode.UDS_DIRECT) { req, send ->
            calledMethods.add(req.method)
            when (req.method) {
                "hello" -> send(
                    """{"v":1,"id":${req.id},"result":{"proto_ver":1,"daemon_ver":"8.2.0","caps":["firewall_gate"]}}""",
                )
                "status.get" -> send(
                    """{"v":1,"id":${req.id},"result":{"daemon_ver":"8.2.0","daemon_pid":1001,"uptime_secs":60,"core_state":"running","firewall_phase":"ready","gate_state":"armed","proxy_method":"TPROXY","proxy_mode":"blacklist","ipv6_enabled":true,"wifi_bypassed":${wifiBypassed.get()},"manual_mode":false,"module_disabled":false}}""",
                )
                "firewall.bypass_disable" -> {
                    wifiBypassed.set(false)
                    send("""{"v":1,"id":${req.id},"result":{"ok":true}}""")
                }
                "firewall.disarm" -> send(
                    """{"v":1,"id":${req.id},"error":{"code":"E_FIREWALL_FAILED","message":"门控链未就绪"}}""",
                )
            }
        }

        val client = HelmRpcClient(
            primaryFactory = { server.openConnection() },
            fallbackFactory = null,
            ioDispatcher = Dispatchers.IO,
        )
        try {
            // 1. Wi-Fi 旁路下点击应调用 bypass_disable 恢复代理
            val afterBypass = HelmTileService.executeToggle(client)
            assertNotNull(afterBypass)
            assertFalse(afterBypass!!.wifiBypassed)
            assertTrue(calledMethods.contains("firewall.bypass_disable"))

            // 2. 再次点击触发 firewall.disarm 业务失败时，应返回真实状态而非 null（不误报未连接 helmd）
            val afterErr = HelmTileService.executeToggle(client)
            assertNotNull("业务失败但 helmd 可达时不得返回 null 误报未连接", afterErr)
            assertEquals(CoreState.RUNNING, afterErr!!.coreState)
            assertEquals(GateState.ARMED, afterErr.gateState)
        } finally {
            client.disconnect()
            client.close()
        }
    }
}
