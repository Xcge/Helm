package com.surfing.app.core.ipc

import com.surfing.app.core.proto.MihomoProxyHttpParams
import com.surfing.app.core.proto.MihomoProxyHttpResult
import com.surfing.app.core.proto.RpcErrorCode
import com.surfing.app.core.proto.SurfJson
import java.net.URLEncoder
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

/**
 * 封装 `surfd` 的 `mihomo.proxy_http` 聚合转发通道，安全访问私有 UDS 上的 Mihomo REST API。
 * APK 全程不直接监听或访问外部 9090 控制口。
 */
class MihomoGateway(
    private val rpcClient: SurfRpcClient,
) {
    /** `GET /proxies`：拉取所有策略组与节点元数据。 */
    suspend fun getProxies(): MihomoProxiesResponse {
        val resp = requestOrThrow("GET", "/proxies")
        return SurfJson.decodeFromString(MihomoProxiesResponse.serializer(), resp.body)
    }

    /** `PUT /proxies/{group}`：手动切换策略组选定节点。 */
    suspend fun selectProxy(groupName: String, nodeName: String) {
        val encodedGroup = encodePathSegment(groupName)
        val body = buildJsonObject { put("name", nodeName) }.toString()
        requestOrThrow("PUT", "/proxies/$encodedGroup", body = body)
    }

    /** `GET /proxies/{name}/delay`：单节点延迟测速，返回毫秒延迟。 */
    suspend fun testProxyDelay(
        proxyName: String,
        testUrl: String = DEFAULT_DELAY_TEST_URL,
        timeoutMs: Int = DEFAULT_DELAY_TIMEOUT_MS,
    ): Int {
        val encodedName = encodePathSegment(proxyName)
        val encodedUrl = encodeQueryValue(testUrl)
        val resp = requestOrThrow(
            method = "GET",
            path = "/proxies/$encodedName/delay?timeout=$timeoutMs&url=$encodedUrl",
            rpcTimeoutMs = SurfRpcClient.DELAY_TEST_TIMEOUT_MS,
        )
        val parsed = SurfJson.decodeFromString(MihomoDelayResponse.serializer(), resp.body)
        return parsed.delay
    }

    /** `GET /group/{group}/delay`：策略组一键批量并发测速，返回 `节点名 -> 延迟(ms)` 映射。 */
    suspend fun testGroupDelay(
        groupName: String,
        testUrl: String = DEFAULT_DELAY_TEST_URL,
        timeoutMs: Int = DEFAULT_DELAY_TIMEOUT_MS,
    ): Map<String, Int> {
        val encodedGroup = encodePathSegment(groupName)
        val encodedUrl = encodeQueryValue(testUrl)
        val resp = requestOrThrow(
            method = "GET",
            path = "/group/$encodedGroup/delay?timeout=$timeoutMs&url=$encodedUrl",
            rpcTimeoutMs = SurfRpcClient.DELAY_TEST_TIMEOUT_MS,
        )
        return SurfJson.decodeFromString<Map<String, Int>>(resp.body)
    }

    /** `GET /configs`：获取 mihomo 当前运行配置（含 `mode` 等）。 */
    suspend fun getConfigs(): MihomoConfigSummary {
        val resp = requestOrThrow("GET", "/configs")
        return SurfJson.decodeFromString(MihomoConfigSummary.serializer(), resp.body)
    }

    /** `PATCH /configs`：切换运行模式（`rule` / `global` / `direct`）。 */
    suspend fun setMode(mode: String) {
        val normalized = mode.lowercase()
        require(normalized in setOf("rule", "global", "direct")) {
            "不支持的 Mihomo 运行模式：$mode"
        }
        val body = buildJsonObject { put("mode", normalized) }.toString()
        requestOrThrow("PATCH", "/configs", body = body)
    }

    /** `GET /providers/proxies`：查询所有订阅提供者（Proxy Providers）。 */
    suspend fun getProxyProviders(): MihomoProxyProvidersResponse {
        val resp = requestOrThrow("GET", "/providers/proxies")
        return SurfJson.decodeFromString(MihomoProxyProvidersResponse.serializer(), resp.body)
    }

    /** `PUT /providers/proxies/{name}`：刷新指定机场订阅。 */
    suspend fun updateProxyProvider(providerName: String) {
        val encoded = encodePathSegment(providerName)
        requestOrThrow(
            method = "PUT",
            path = "/providers/proxies/$encoded",
            rpcTimeoutMs = SurfRpcClient.DELAY_TEST_TIMEOUT_MS,
        )
    }

    /** `GET /rules`：查询当前分流规则列表。 */
    suspend fun getRules(): MihomoRulesResponse {
        val resp = requestOrThrow("GET", "/rules")
        return SurfJson.decodeFromString(MihomoRulesResponse.serializer(), resp.body)
    }

    /** `GET /providers/rules`：查询规则集提供者。 */
    suspend fun getRuleProviders(): JsonObject {
        val resp = requestOrThrow("GET", "/providers/rules")
        return SurfJson.decodeFromString(JsonObject.serializer(), resp.body)
    }

    /** `PUT /providers/rules/{name}`：更新指定规则集。 */
    suspend fun updateRuleProvider(providerName: String) {
        val encoded = encodePathSegment(providerName)
        requestOrThrow(
            method = "PUT",
            path = "/providers/rules/$encoded",
            rpcTimeoutMs = SurfRpcClient.DELAY_TEST_TIMEOUT_MS,
        )
    }

    /** `GET /connections`：查询当前活跃连接与累计流量。 */
    suspend fun getConnections(): MihomoConnectionsResponse {
        val resp = requestOrThrow("GET", "/connections")
        return SurfJson.decodeFromString(MihomoConnectionsResponse.serializer(), resp.body)
    }

    /** `DELETE /connections/{id}`：断开单条活跃连接。 */
    suspend fun closeConnection(connectionId: String) {
        val encoded = encodePathSegment(connectionId)
        requestOrThrow("DELETE", "/connections/$encoded")
    }

    /** `DELETE /connections`：一键断开全部活跃连接。 */
    suspend fun closeAllConnections() {
        requestOrThrow("DELETE", "/connections")
    }

    /** `POST /cache/fakeip/flush`：清理 Fake-IP 缓存。 */
    suspend fun flushFakeIpCache() {
        requestOrThrow("POST", "/cache/fakeip/flush")
    }

    /** `GET /dns/query`：使用 mihomo 内置 DNS 探测指定域名解析结果。 */
    suspend fun queryDns(domain: String, recordType: String = "A"): JsonObject {
        val name = encodeQueryValue(domain)
        val type = encodeQueryValue(recordType)
        val resp = requestOrThrow("GET", "/dns/query?name=$name&type=$type")
        return SurfJson.decodeFromString(JsonObject.serializer(), resp.body)
    }

    private suspend fun requestOrThrow(
        method: String,
        path: String,
        body: String? = null,
        rpcTimeoutMs: Long = SurfRpcClient.DEFAULT_RPC_TIMEOUT_MS,
    ): MihomoProxyHttpResult {
        val res = rpcClient.proxyHttp(
            MihomoProxyHttpParams(method = method, path = path, body = body),
            timeoutMs = rpcTimeoutMs,
        )
        if (res.status !in 200..299) {
            val code = when (res.status) {
                400, 404, 422 -> RpcErrorCode.E_INVALID_PARAM
                401, 403 -> RpcErrorCode.E_UNAUTHORIZED
                408, 504 -> RpcErrorCode.E_INTERNAL
                else -> RpcErrorCode.E_CORE_UNAVAILABLE
            }
            val hint = when (res.status) {
                408, 504 -> "节点测速或上游请求超时（HTTP ${res.status}）"
                else -> "Mihomo 返回 HTTP ${res.status}（$method $path）：${res.body.take(240)}"
            }
            throw SurfRpcException(
                errorCode = code,
                message = hint,
            )
        }
        return res
    }

    companion object {
        const val DEFAULT_DELAY_TEST_URL = "https://www.gstatic.com/generate_204"
        const val DEFAULT_DELAY_TIMEOUT_MS = 5_000

        /** RFC 3986 路径段编码：将空格编码为 `%20` 而非 `+`，适配含 Emoji 与空格的节点名。 */
        internal fun encodePathSegment(segment: String): String =
            URLEncoder.encode(segment, "UTF-8").replace("+", "%20")

        internal fun encodeQueryValue(value: String): String =
            URLEncoder.encode(value, "UTF-8").replace("+", "%20")
    }
}

@Serializable
data class MihomoProxiesResponse(
    val proxies: Map<String, MihomoProxyItem> = emptyMap(),
)

@Serializable
data class MihomoProxyItem(
    val name: String = "",
    val type: String = "",
    val now: String? = null,
    val all: List<String> = emptyList(),
    val history: List<MihomoDelayHistory> = emptyList(),
    val udp: Boolean = false,
    val hidden: Boolean = false,
    val icon: String? = null,
) {
    val isGroup: Boolean get() = all.isNotEmpty()
    val latestDelayMs: Int? get() = history.lastOrNull()?.delay?.takeIf { it > 0 }
}

@Serializable
data class MihomoDelayHistory(
    val time: String = "",
    val delay: Int = 0,
)

@Serializable
data class MihomoDelayResponse(
    val delay: Int = 0,
)

@Serializable
data class MihomoConfigSummary(
    val mode: String = "rule",
    @SerialName("mixed-port") val mixedPort: Int? = null,
    @SerialName("redir-port") val redirPort: Int? = null,
    @SerialName("tproxy-port") val tproxyPort: Int? = null,
    val ipv6: Boolean = false,
)

@Serializable
data class MihomoProxyProvidersResponse(
    val providers: Map<String, MihomoProxyProvider> = emptyMap(),
)

@Serializable
data class MihomoProxyProvider(
    val name: String = "",
    val type: String = "",
    val vehicleType: String = "",
    val updatedAt: String? = null,
    val proxies: List<MihomoProxyItem> = emptyList(),
    val subscriptionInfo: MihomoSubscriptionInfo? = null,
)

@Serializable
data class MihomoSubscriptionInfo(
    @SerialName("Upload") val upload: Long = 0,
    @SerialName("Download") val download: Long = 0,
    @SerialName("Total") val total: Long = 0,
    @SerialName("Expire") val expire: Long = 0,
)

@Serializable
data class MihomoRulesResponse(
    val rules: List<MihomoRuleItem> = emptyList(),
)

@Serializable
data class MihomoRuleItem(
    val type: String = "",
    val payload: String = "",
    val proxy: String = "",
)

@Serializable
data class MihomoConnectionsResponse(
    val downloadTotal: Long = 0,
    val uploadTotal: Long = 0,
    val connections: List<MihomoConnectionItem> = emptyList(),
)

@Serializable
data class MihomoConnectionItem(
    val id: String = "",
    val upload: Long = 0,
    val download: Long = 0,
    val start: String = "",
    val rule: String = "",
    val rulePayload: String = "",
    val chains: List<String> = emptyList(),
    val metadata: MihomoConnectionMetadata = MihomoConnectionMetadata(),
)

@Serializable
data class MihomoConnectionMetadata(
    val network: String = "",
    val type: String = "",
    val host: String = "",
    val destinationIP: String = "",
    val destinationPort: String = "",
    val sourceIP: String = "",
    val sourcePort: String = "",
    val processPath: String = "",
    val process: String = "",
)
