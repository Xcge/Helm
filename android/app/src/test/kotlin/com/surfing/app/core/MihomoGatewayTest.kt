package com.surfing.app.core

import com.surfing.app.core.ipc.MihomoGateway
import com.surfing.app.core.ipc.SurfRpcClient
import com.surfing.app.core.ipc.SurfRpcException
import com.surfing.app.core.ipc.TransportMode
import com.surfing.app.core.proto.MihomoProxyHttpParams
import com.surfing.app.core.proto.RpcErrorCode
import com.surfing.app.core.proto.SurfJson
import com.surfing.app.data.ConnectionResolver
import com.surfing.app.data.ConnectionSourceKind
import java.util.concurrent.CopyOnWriteArrayList
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class MihomoGatewayTest {
    @Test
    fun encodesEmojiPathsAndParsesProxiesDelaysAndErrors() = runBlocking {
        val captured = CopyOnWriteArrayList<MihomoProxyHttpParams>()

        val server = FakePipeServer(TransportMode.UDS_DIRECT) { req, send ->
            when (req.method) {
                "hello" -> send(
                    """{"v":1,"id":${req.id},"result":{"proto_ver":1,"daemon_ver":"8.0.0-alpha.1","caps":["mihomo_proxy"]}}""",
                )
                "mihomo.proxy_http" -> {
                    val p = SurfJson.decodeFromJsonElement(MihomoProxyHttpParams.serializer(), req.params!!)
                    captured.add(p)
                    val (status, body) = when {
                        p.method == "GET" && p.path == "/proxies" -> 200 to
                            """{"proxies":{"节点选择":{"name":"节点选择","type":"Selector","now":"🇭🇰 香港 IEPL 01","all":["🇭🇰 香港 IEPL 01","🇯🇵 日本 02"]},"🇭🇰 香港 IEPL 01":{"name":"🇭🇰 香港 IEPL 01","type":"Shadowsocks","history":[{"time":"2026-12-29T21:00:00Z","delay":42}]}}}"""
                        p.method == "PUT" && p.path.startsWith("/proxies/") -> 204 to ""
                        p.method == "GET" && p.path.startsWith("/group/") -> 200 to
                            """{"🇭🇰 香港 IEPL 01":38,"🇯🇵 日本 02":65}"""
                        p.method == "PATCH" && p.path == "/configs" -> 204 to ""
                        p.method == "POST" && p.path == "/cache/fakeip/flush" -> 204 to ""
                        else -> 503 to """{"message":"core unavailable"}"""
                    }
                    val escapedBody = kotlinx.serialization.json.JsonPrimitive(body).toString()
                    send("""{"v":1,"id":${req.id},"result":{"status":$status,"headers":{},"body":$escapedBody}}""")
                }
            }
        }

        val client = SurfRpcClient(
            primaryFactory = { server.openConnection() },
            fallbackFactory = null,
            ioDispatcher = Dispatchers.IO,
        )
        val gateway = MihomoGateway(client)

        val proxies = gateway.getProxies()
        val group = proxies.proxies["节点选择"]!!
        assertTrue(group.isGroup)
        assertEquals("🇭🇰 香港 IEPL 01", group.now)
        assertEquals(42, proxies.proxies["🇭🇰 香港 IEPL 01"]!!.latestDelayMs)

        gateway.selectProxy("节点选择", "🇭🇰 香港 IEPL 01")
        val selectReq = captured.last()
        assertTrue("路径段空格应编码为 %20", !selectReq.path.contains("+"))
        assertTrue(selectReq.body!!.contains("🇭🇰 香港 IEPL 01"))

        val delays = gateway.testGroupDelay("节点选择")
        assertEquals(38, delays["🇭🇰 香港 IEPL 01"])
        assertEquals(65, delays["🇯🇵 日本 02"])

        gateway.setMode("global")
        assertEquals("""{"mode":"global"}""", captured.last().body)

        gateway.flushFakeIpCache()

        // 503 应抛 SurfRpcException
        val err = runCatching { gateway.getRules() }.exceptionOrNull()
        assertTrue(err is SurfRpcException)
        assertEquals(RpcErrorCode.E_CORE_UNAVAILABLE, (err as SurfRpcException).errorCode)

        client.disconnect()
    }

    @Test
    fun pathSegmentEncoderUsesPercent20InsteadOfPlus() {
        val encoded = MihomoGateway.encodePathSegment("🇭🇰 香港 IEPL 01")
        assertTrue(!encoded.contains("+"))
        assertTrue(encoded.contains("%20"))
    }

    @Test
    fun parsesMeowRsContractPayloadsWithNumericPortsHiddenGroupsAndSubscriptionInfo() = runBlocking {
        val server = FakePipeServer(TransportMode.UDS_DIRECT) { req, send ->
            when (req.method) {
                "hello" -> send(
                    """{"v":1,"id":${req.id},"result":{"proto_ver":1,"daemon_ver":"8.1.0","caps":["mihomo_proxy","core_switch"]}}""",
                )
                "mihomo.proxy_http" -> {
                    val p = SurfJson.decodeFromJsonElement(MihomoProxyHttpParams.serializer(), req.params!!)
                    val (status, body) = when {
                        p.method == "GET" && p.path == "/connections" -> 200 to
                            """{"downloadTotal":4096,"uploadTotal":1024,"connections":[{"id":"conn-meow-1","upload":256,"download":512,"start":"2026-12-30T15:00:00Z","rule":"PROCESS-NAME","rulePayload":"com.xingin.xhs","chains":["DIRECT"],"metadata":{"network":"tcp","type":"TProxy","host":"api.xiaohongshu.com","destinationIP":"180.101.50.1","destinationPort":443,"sourceIP":"127.0.0.1","sourcePort":51234,"processPath":"com.xingin.xhs","process":"com.xingin.xhs"}}]}"""
                        p.method == "GET" && p.path == "/proxies" -> 200 to
                            """{"proxies":{"🇭🇰 香港自动":{"name":"🇭🇰 香港自动","type":"URLTest","now":"Main：HK 01","all":["Main：HK 01"],"hidden":true,"icon":"https://example.com/hk.png"},"⛔️ 禁止·拒绝连接":{"name":"⛔️ 禁止·拒绝连接","type":"Reject","udp":true}}}"""
                        p.method == "GET" && p.path == "/providers/proxies" -> 200 to
                            """{"providers":{"Main":{"name":"Main","type":"Proxy","vehicleType":"HTTP","proxies":[],"subscriptionInfo":{"Upload":1024,"Download":2048,"Total":1048576,"Expire":1893456000}}}}"""
                        else -> 404 to """{"message":"not found"}"""
                    }
                    val escapedBody = kotlinx.serialization.json.JsonPrimitive(body).toString()
                    send("""{"v":1,"id":${req.id},"result":{"status":$status,"headers":{},"body":$escapedBody}}""")
                }
            }
        }

        val client = SurfRpcClient(
            primaryFactory = { server.openConnection() },
            fallbackFactory = null,
            ioDispatcher = Dispatchers.IO,
        )
        val gateway = MihomoGateway(client)

        val conns = gateway.getConnections()
        assertEquals(1, conns.connections.size)
        val conn = conns.connections.first()
        assertEquals("51234", conn.metadata.sourcePort)
        assertEquals("443", conn.metadata.destinationPort)
        assertEquals("com.xingin.xhs", conn.metadata.processPath)

        val resolved = ConnectionResolver.resolve(
            item = conn,
            appLabelMap = mapOf("com.xingin.xhs" to "小红书"),
            neighborsByIp = emptyMap(),
            localIps = setOf("127.0.0.1"),
        )
        assertEquals(ConnectionSourceKind.LOCAL_APP, resolved.source.kind)
        assertEquals("小红书", resolved.source.label)
        assertEquals("api.xiaohongshu.com:443", resolved.displayTarget)

        val proxies = gateway.getProxies()
        val hiddenGroup = proxies.proxies["🇭🇰 香港自动"]!!
        assertTrue(hiddenGroup.hidden)
        assertEquals("https://example.com/hk.png", hiddenGroup.icon)
        val rejectProxy = proxies.proxies["⛔️ 禁止·拒绝连接"]!!
        assertEquals("Reject", rejectProxy.type)
        assertEquals("⛔️ 禁止·拒绝连接", rejectProxy.name)

        val providers = gateway.getProxyProviders()
        val sub = providers.providers["Main"]!!.subscriptionInfo!!
        assertEquals(1024L, sub.upload)
        assertEquals(2048L, sub.download)
        assertEquals(1048576L, sub.total)
        assertEquals(1893456000L, sub.expire)

        client.disconnect()
    }
}
