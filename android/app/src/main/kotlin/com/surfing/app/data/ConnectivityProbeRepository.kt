package com.surfing.app.data

import com.surfing.app.core.ipc.MihomoGateway
import java.net.URL
import javax.net.ssl.HttpsURLConnection
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext

/**
 * 总览页「当前出口」三路连通性探测目标：
 * - Huawei：国内直连连通性
 * - Google：国际代理连通性
 * - Cloudflare：全球 CDN 边缘连通性
 */
enum class ConnectivityProbeTarget(
    val label: String,
    val url: String,
) {
    HUAWEI("Huawei", "https://connectivitycheck.platform.hicloud.com/generate_204"),
    GOOGLE("Google", "https://www.gstatic.com/generate_204"),
    CLOUDFLARE("Cloudflare", "https://cp.cloudflare.com/generate_204"),
}

/** 单个连通性探针的 UI 展示态（`delayMs == null` 未测，`< 0` 超时，`> 0` 真实毫秒延迟）。 */
data class ConnectivityProbeItem(
    val target: ConnectivityProbeTarget,
    val delayMs: Int? = null,
    val isTesting: Boolean = false,
)

/**
 * 轻量前景连通性探测仓库：
 * - 核心运行时优先经 `MihomoGateway` 测速，自动享 Mihomo 内置 `unified-delay: true` + `tcp-concurrent: true`，
 *   消除冷建连 6~7 轮握手与 IPv6 Happy Eyeballs 回退导致的几千毫秒虚高；
 * - 核心未运行时自动降级为本机 HTTPS 204 探测；
 * - 严格由总览页前台生命周期驱动，切出页面或退后台立刻取消协程，绝不产生后台流量。
 */
class ConnectivityProbeRepository(
    private val gateway: MihomoGateway? = null,
    private val probeExecutor: (suspend (ConnectivityProbeTarget) -> Int)? = null,
) {
    constructor(probeExecutor: suspend (ConnectivityProbeTarget) -> Int) : this(
        gateway = null,
        probeExecutor = probeExecutor,
    )

    /** 兼容单参调用，默认按未运行/自定义执行器执行。 */
    suspend fun probeAll(
        onEachFinished: (ConnectivityProbeTarget, Int) -> Unit,
    ): Map<ConnectivityProbeTarget, Int> = probeAll(
        primaryProxyName = null,
        directProxyName = null,
        coreRunning = false,
        onEachFinished = onEachFinished,
    )

    /** 并发探测三路连通性，每路完成立即回调更新 UI，避免慢链路拖慢快链路显示。 */
    suspend fun probeAll(
        primaryProxyName: String? = null,
        directProxyName: String? = null,
        coreRunning: Boolean = false,
        onEachFinished: (ConnectivityProbeTarget, Int) -> Unit,
    ): Map<ConnectivityProbeTarget, Int> = coroutineScope {
        ConnectivityProbeTarget.entries
            .map { target ->
                async {
                    val delayMs = try {
                        probeSingleTarget(
                            target = target,
                            primaryProxyName = primaryProxyName,
                            directProxyName = directProxyName,
                            coreRunning = coreRunning,
                        )
                    } catch (e: CancellationException) {
                        throw e
                    } catch (_: Throwable) {
                        -1
                    }
                    val normalized = if (delayMs > 0) delayMs else -1
                    onEachFinished(target, normalized)
                    target to normalized
                }
            }
            .awaitAll()
            .toMap()
    }

    private suspend fun probeSingleTarget(
        target: ConnectivityProbeTarget,
        primaryProxyName: String?,
        directProxyName: String?,
        coreRunning: Boolean,
    ): Int {
        probeExecutor?.let { return it(target) }

        val gw = gateway
        if (coreRunning && gw != null) {
            return when (target) {
                ConnectivityProbeTarget.HUAWEI -> probeDirectViaMihomo(gw, target, directProxyName)
                ConnectivityProbeTarget.GOOGLE,
                ConnectivityProbeTarget.CLOUDFLARE,
                -> probeExitViaMihomo(gw, target, primaryProxyName)
            }
        }
        return defaultHttpsProbe(target)
    }

    private suspend fun probeDirectViaMihomo(
        gw: MihomoGateway,
        target: ConnectivityProbeTarget,
        directProxyName: String?,
    ): Int {
        val candidates = buildList {
            directProxyName?.takeIf { it.isNotBlank() }?.let { add(it) }
            if ("DIRECT" !in this) add("DIRECT")
        }
        for (proxy in candidates) {
            val res = try {
                gw.testProxyDelay(
                    proxyName = proxy,
                    testUrl = target.url,
                    timeoutMs = DIRECT_PROBE_TIMEOUT_MS,
                )
            } catch (e: CancellationException) {
                throw e
            } catch (_: Throwable) {
                -1
            }
            if (res > 0) return res
        }
        return defaultHttpsProbe(target)
    }

    private suspend fun probeExitViaMihomo(
        gw: MihomoGateway,
        target: ConnectivityProbeTarget,
        primaryProxyName: String?,
    ): Int {
        val targetProxy = primaryProxyName?.takeIf { it.isNotBlank() } ?: DEFAULT_PRIMARY_GROUP
        return try {
            gw.testProxyDelay(
                proxyName = targetProxy,
                testUrl = target.url,
                timeoutMs = PROXY_PROBE_TIMEOUT_MS,
            )
        } catch (e: CancellationException) {
            throw e
        } catch (_: Throwable) {
            -1
        }
    }

    companion object {
        private const val DIRECT_PROBE_TIMEOUT_MS = 4_000
        private const val PROXY_PROBE_TIMEOUT_MS = 5_000
        private const val FALLBACK_HTTP_TIMEOUT_MS = 3_500
        private const val DEFAULT_PRIMARY_GROUP = "总模式"

        internal suspend fun defaultHttpsProbe(target: ConnectivityProbeTarget): Int =
            withContext(Dispatchers.IO) {
                var conn: HttpsURLConnection? = null
                try {
                    val startNs = System.nanoTime()
                    conn = (URL(target.url).openConnection() as HttpsURLConnection).apply {
                        requestMethod = "GET"
                        connectTimeout = FALLBACK_HTTP_TIMEOUT_MS
                        readTimeout = FALLBACK_HTTP_TIMEOUT_MS
                        useCaches = false
                        instanceFollowRedirects = false
                        setRequestProperty("Connection", "keep-alive")
                        setRequestProperty("Cache-Control", "no-cache")
                    }
                    val code = conn.responseCode
                    val elapsedMs = ((System.nanoTime() - startNs) / 1_000_000L).toInt()
                    if (code in 200..399) {
                        elapsedMs.coerceAtLeast(1)
                    } else {
                        -1
                    }
                } catch (e: CancellationException) {
                    throw e
                } catch (_: Throwable) {
                    -1
                } finally {
                    runCatching { conn?.disconnect() }
                }
            }
    }
}
