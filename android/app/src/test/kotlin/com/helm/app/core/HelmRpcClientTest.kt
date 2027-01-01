package com.helm.app.core

import com.helm.app.core.ipc.ConnectionState
import com.helm.app.core.ipc.RootStdioTransportFactory
import com.helm.app.core.ipc.HelmConnection
import com.helm.app.core.ipc.HelmRpcClient
import com.helm.app.core.ipc.HelmRpcException
import com.helm.app.core.ipc.TransportMode
import com.helm.app.core.proto.CoreState
import com.helm.app.core.proto.DaemonCaps
import com.helm.app.core.proto.DaemonEventPayload
import com.helm.app.core.proto.FrameCodec
import com.helm.app.core.proto.RpcErrorCode
import com.helm.app.core.proto.RpcRequest
import com.helm.app.core.proto.HelmJson
import java.io.IOException
import java.io.PipedInputStream
import java.io.PipedOutputStream
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** 基于真实管道与 `FrameCodec` 字节流的内存测试连接。 */
internal class FakePipeServer(
    val mode: TransportMode,
    private val handler: (req: RpcRequest, sendFrame: (String) -> Unit) -> Unit,
) {
    fun openConnection(): HelmConnection {
        val c2sIn = PipedInputStream(64 * 1024)
        val c2sOut = PipedOutputStream(c2sIn)
        val s2cIn = PipedInputStream(64 * 1024)
        val s2cOut = PipedOutputStream(s2cIn)
        val open = AtomicBoolean(true)
        val sendLock = Any()

        val sendFrame: (String) -> Unit = { rawJson ->
            synchronized(sendLock) {
                if (open.get()) {
                    FrameCodec.writeFrame(s2cOut, rawJson)
                }
            }
        }

        val serverThread = Thread {
            try {
                while (open.get()) {
                    val raw = FrameCodec.readFrame(c2sIn) ?: break
                    val req = HelmJson.decodeFromString(RpcRequest.serializer(), raw)
                    handler(req, sendFrame)
                }
            } catch (_: Throwable) {
            } finally {
                runCatching { s2cOut.close() }
                runCatching { c2sIn.close() }
            }
        }.apply {
            isDaemon = true
            start()
        }

        return object : HelmConnection {
            override val mode: TransportMode = this@FakePipeServer.mode
            override val isOpen: Boolean get() = open.get()

            override fun writeFrame(jsonPayload: String) {
                if (!open.get()) throw IOException("closed")
                FrameCodec.writeFrame(c2sOut, jsonPayload)
            }

            override fun readFrame(): String? {
                if (!open.get()) return null
                return FrameCodec.readFrame(s2cIn)
            }

            override fun close() {
                if (open.compareAndSet(true, false)) {
                    runCatching { c2sOut.close() }
                    runCatching { s2cIn.close() }
                    serverThread.interrupt()
                }
            }
        }
    }
}

class HelmRpcClientTest {
    @Test
    fun multiplexesOutOfOrderResponsesAndDeliversLiveEvents() = runBlocking {
        val server = FakePipeServer(TransportMode.UDS_DIRECT) { req, send ->
            when (req.method) {
                "hello" -> send(
                    """{"v":1,"id":${req.id},"result":{"proto_ver":1,"daemon_ver":"8.0.0-alpha.1","caps":["tx_config","mihomo_proxy","events_stream"]}}""",
                )
                "slow.op" -> Thread {
                    Thread.sleep(120)
                    send("""{"v":1,"id":${req.id},"result":{"tag":"slow"}}""")
                }.start()
                "fast.op" -> {
                    send("""{"v":1,"id":${req.id},"result":{"tag":"fast"}}""")
                    // 同时插播一条实时事件帧
                    send(
                        """{"v":1,"event":"core.state","ts_ms":1735473600000,"payload":{"kind":"core_state_changed","state":"running","pid":2026}}""",
                    )
                }
                "bad.config" -> send(
                    """{"v":1,"id":${req.id},"error":{"code":"E_CONFIG_VALIDATION_FAILED","message":"line 12 syntax error"}}""",
                )
            }
        }

        val client = HelmRpcClient(
            primaryFactory = { server.openConnection() },
            fallbackFactory = null,
            ioDispatcher = Dispatchers.IO,
        )

        val connected = client.ensureConnected()
        assertEquals(TransportMode.UDS_DIRECT, connected.mode)
        assertTrue(connected.hasCap(DaemonCaps.MIHOMO_PROXY))

        val eventDeferred = async { client.events.first() }
        val slowDeferred = async { client.call("slow.op") }
        val fastDeferred = async { client.call("fast.op") }

        assertTrue(fastDeferred.await().result.toString().contains("fast"))
        assertTrue(slowDeferred.await().result.toString().contains("slow"))

        val ev = eventDeferred.await()
        val payload = ev.parsePayload() as DaemonEventPayload.CoreStateChanged
        assertEquals(CoreState.RUNNING, payload.state)
        assertEquals(2026, payload.pid)

        // 错误码结构化抛出
        val thrown = runCatching { client.call("bad.config") }.exceptionOrNull()
        assertTrue(thrown is HelmRpcException)
        assertEquals(RpcErrorCode.E_CONFIG_VALIDATION_FAILED, (thrown as HelmRpcException).errorCode)

        client.disconnect()
    }

    @Test
    fun fallsBackToRootStdioWhenUdsUnauthorizedAndDisconnectsInBackground() = runBlocking {
        val unauthorizedUds = FakePipeServer(TransportMode.UDS_DIRECT) { req, send ->
            send("""{"v":1,"id":${req.id},"error":{"code":"E_UNAUTHORIZED","message":"uid not allowed"}}""")
        }
        val rootFallback = FakePipeServer(TransportMode.ROOT_STDIO_OFFLINE) { req, send ->
            when (req.method) {
                "hello" -> send(
                    """{"v":1,"id":${req.id},"result":{"proto_ver":1,"daemon_ver":"8.0.0-alpha.1","caps":["tx_config"]}}""",
                )
                "network.wifi_status" -> send(
                    """{"v":1,"id":${req.id},"result":{"connected":true,"ssid":"ChinaNet-615","bssid":"88:94:7e:bf:a8:ef","wifi_bypassed":false,"network_control_enabled":true}}""",
                )
            }
        }

        val client = HelmRpcClient(
            primaryFactory = { unauthorizedUds.openConnection() },
            fallbackFactory = { rootFallback.openConnection() },
            ioDispatcher = Dispatchers.IO,
            backgroundDisconnectDelayMs = 120L,
        )

        val state = client.ensureConnected()
        assertEquals(TransportMode.ROOT_STDIO_OFFLINE, state.mode)
        assertTrue(state.isOfflineFallback)

        val wifi = client.getWifiStatus()
        assertTrue(wifi.connected)
        assertEquals("ChinaNet-615", wifi.ssid)

        // 切后台后应自动断开，杜绝后台常驻
        client.onAppBackground()
        delay(260L)
        assertEquals(ConnectionState.Disconnected, client.connectionState.value)
    }

    @Test
    fun reconnectInBackgroundSchedulesAutoDisconnect() = runBlocking {
        val server = FakePipeServer(TransportMode.UDS_DIRECT) { req, send ->
            when (req.method) {
                "hello" -> send(
                    """{"v":1,"id":${req.id},"result":{"proto_ver":1,"daemon_ver":"8.2.0","caps":["tx_config"]}}""",
                )
                "ping.bg" -> send("""{"v":1,"id":${req.id},"result":{"ok":true}}""")
            }
        }

        val client = HelmRpcClient(
            primaryFactory = { server.openConnection() },
            fallbackFactory = null,
            ioDispatcher = Dispatchers.IO,
            backgroundDisconnectDelayMs = 120L,
        )

        client.ensureConnected()
        client.onAppBackground()
        delay(260L)
        assertEquals(ConnectionState.Disconnected, client.connectionState.value)

        // 保持后台状态下若被意外触发建连，应自动再次调度延后断开兜底
        val reconnected = client.ensureConnected()
        assertEquals(TransportMode.UDS_DIRECT, reconnected.mode)
        assertTrue(client.call("ping.bg").result.toString().contains("true"))

        delay(260L)
        assertEquals(ConnectionState.Disconnected, client.connectionState.value)
        client.close()
    }

    @Test
    fun upgradesFromOfflineFallbackToUdsAutomaticallyOnceDaemonReady() = runBlocking {
        var daemonReady = false
        val primaryServer = FakePipeServer(TransportMode.UDS_DIRECT) { req, send ->
            when (req.method) {
                "hello" -> send(
                    """{"v":1,"id":${req.id},"result":{"proto_ver":1,"daemon_ver":"8.0.1","caps":["tx_config","events_stream"]}}""",
                )
                "ping.check" -> send("""{"v":1,"id":${req.id},"result":{"ok":true}}""")
            }
        }
        val offlineServer = FakePipeServer(TransportMode.ROOT_STDIO_OFFLINE) { req, send ->
            if (req.method == "hello") {
                send("""{"v":1,"id":${req.id},"result":{"proto_ver":1,"daemon_ver":"8.0.1","caps":["offline_fallback"]}}""")
            }
        }

        val client = HelmRpcClient(
            primaryFactory = {
                if (!daemonReady) throw java.io.IOException("ENOENT: helmd.sock not ready")
                primaryServer.openConnection()
            },
            fallbackFactory = { offlineServer.openConnection() },
            ioDispatcher = Dispatchers.IO,
            backgroundDisconnectDelayMs = 120L,
            offlineUpgradeIntervalMs = 80L,
        )

        val initial = client.ensureConnected()
        assertEquals(TransportMode.ROOT_STDIO_OFFLINE, initial.mode)
        assertTrue(initial.isOfflineFallback)

        // 模拟开机 3 秒后 helmd.sock 就绪，客户端应自动无缝升级至 UDS_DIRECT
        daemonReady = true
        delay(260L)

        val upgraded = client.connectionState.value as? ConnectionState.Connected
        assertTrue(upgraded != null && upgraded.mode == TransportMode.UDS_DIRECT)
        assertTrue(upgraded != null && !upgraded.isOfflineFallback)
        assertTrue(client.call("ping.check").result.toString().contains("true"))

        client.disconnect()
    }

    @Test
    fun rootStdioShellCommandPassesPosixShSyntaxCheck() {
        val cmd = RootStdioTransportFactory.buildShellCommand(
            socketPath = FrameCodec.DEFAULT_SOCKET_PATH,
            candidates = RootStdioTransportFactory.DEFAULT_HELMCTL_CANDIDATES,
        )
        assertTrue(cmd.contains("elif [ -x "))
        val proc = ProcessBuilder("/bin/sh", "-n", "-c", cmd)
            .redirectErrorStream(true)
            .start()
        val output = proc.inputStream.bufferedReader().readText()
        assertEquals("Shell 语法检查失败：$output\n命令：$cmd", 0, proc.waitFor())
    }
}
