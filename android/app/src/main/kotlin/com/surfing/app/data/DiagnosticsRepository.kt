package com.surfing.app.data

import com.surfing.app.core.ipc.MihomoGateway
import com.surfing.app.core.ipc.SurfRpcClient
import com.surfing.app.core.proto.ConfigAuditResult
import com.surfing.app.core.proto.CoreEnginesResult
import com.surfing.app.core.proto.CoreSwitchResult
import com.surfing.app.core.proto.DaemonEvent
import com.surfing.app.core.proto.FirewallCheckResult
import com.surfing.app.core.proto.FirewallRepairResult
import com.surfing.app.core.proto.LogTailChannel
import com.surfing.app.core.proto.LogsTailResult
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.jsonPrimitive

/**
 * 诊断与排障仓库：防火墙巡检/自愈/紧急清理、配置基线审计、历史与实时日志、Fake-IP 清理与 DNS 查询。
 */
class DiagnosticsRepository(
    private val rpcClient: SurfRpcClient,
    private val mihomoGateway: MihomoGateway,
) {
    val events: SharedFlow<DaemonEvent> = rpcClient.events

    suspend fun checkFirewall(): FirewallCheckResult = rpcClient.checkFirewall("check")

    suspend fun repairFirewall(): FirewallRepairResult = rpcClient.repairFirewall()

    suspend fun syncLocalIps(): Boolean {
        val res = rpcClient.firewallAction("sync_local_ips")
        return res["updated"]?.jsonPrimitive?.booleanOrNull ?: false
    }

    suspend fun emergencyClean(): Pair<Boolean, List<String>> {
        val res = rpcClient.firewallAction("emergency_clean")
        val ok = res["ok"]?.jsonPrimitive?.booleanOrNull ?: false
        val issues = (res["issues"] as? kotlinx.serialization.json.JsonArray)
            ?.mapNotNull { it.jsonPrimitive.content }
            .orEmpty()
        return ok to issues
    }

    suspend fun auditConfig(): ConfigAuditResult = rpcClient.auditConfig()

    suspend fun tailLogs(channel: LogTailChannel, maxLines: Int = 200): LogsTailResult =
        rpcClient.tailLogs(channel, maxLines)

    suspend fun flushFakeIpCache() = mihomoGateway.flushFakeIpCache()

    suspend fun queryDns(domain: String, recordType: String = "A"): JsonObject =
        mihomoGateway.queryDns(domain, recordType)

    suspend fun getCoreEngines(): CoreEnginesResult = rpcClient.getCoreEngines()

    suspend fun switchCore(
        targetEngine: String,
        verifyTimeoutMs: Long? = null,
        autoRollback: Boolean = true,
    ): CoreSwitchResult = rpcClient.switchCore(
        targetEngine = targetEngine,
        verifyTimeoutMs = verifyTimeoutMs,
        autoRollback = autoRollback,
    )
}
