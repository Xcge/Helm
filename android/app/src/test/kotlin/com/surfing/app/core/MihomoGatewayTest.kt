package com.surfing.app.core

import com.surfing.app.core.ipc.MihomoGateway
import com.surfing.app.core.ipc.SurfRpcClient
import com.surfing.app.core.ipc.SurfRpcException
import com.surfing.app.core.ipc.TransportMode
import com.surfing.app.core.proto.MihomoProxyHttpParams
import com.surfing.app.core.proto.RpcErrorCode
import com.surfing.app.core.proto.SurfJson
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
}
