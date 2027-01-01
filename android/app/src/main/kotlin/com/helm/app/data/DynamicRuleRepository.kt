package com.helm.app.data

import com.helm.app.core.ipc.MihomoGateway
import com.helm.app.core.ipc.HelmRpcClient
import com.helm.app.core.ipc.runSuspendCatching
import com.helm.app.core.proto.DynamicRuleAction
import com.helm.app.core.proto.DynamicRuleApplyParams
import com.helm.app.core.proto.DynamicRuleApplyResult
import com.helm.app.core.proto.DynamicRuleListResult
import com.helm.app.core.proto.DynamicRuleMatchType
import com.helm.app.core.proto.DynamicRulePromoteResult
import com.helm.app.core.proto.DynamicRuleResetResult
import com.helm.app.core.proto.DynamicRuleUndoResult
import java.net.NetworkInterface
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext

/** 活跃连接快照（已完成三层来源归属反查）。 */
data class ActiveConnectionsSnapshot(
    val uploadTotal: Long,
    val downloadTotal: Long,
    val connections: List<ActiveConnectionUi>,
)

/**
 * 规则页动态「当前连接」与动态直连/代理闭环仓库。
 */
class DynamicRuleRepository(
    private val rpcClient: HelmRpcClient,
    private val gateway: MihomoGateway,
    private val hotspotAliasStore: HotspotAliasStore = InMemoryHotspotAliasStore(),
    private val localIpsProvider: () -> Set<String> = ::readDeviceLocalIps,
) {
    suspend fun fetchActiveConnections(
        appLabelMap: Map<String, String>,
    ): ActiveConnectionsSnapshot = coroutineScope {
        val connsDeferred = async { gateway.getConnections() }
        val neighborsDeferred = async {
            runSuspendCatching { rpcClient.listNeighbors().entries }.getOrDefault(emptyList())
        }
        val localIpsDeferred = async {
            withContext(Dispatchers.IO) { runCatching { localIpsProvider() }.getOrDefault(DEFAULT_LOCAL_IPS) }
        }

        val connsResp = connsDeferred.await()
        val neighborsList = neighborsDeferred.await()
        val neighborsByIp = ConnectionResolver.indexNeighborsByIp(neighborsList)
        val ipv4ByMac = ConnectionResolver.buildIpv4ByMac(neighborsList)
        val aliasesByMac = hotspotAliasStore.loadAll()
        val localIps = localIpsDeferred.await()

        val resolved = withContext(Dispatchers.Default) {
            connsResp.connections.map { item ->
                ConnectionResolver.resolve(
                    item = item,
                    appLabelMap = appLabelMap,
                    neighborsByIp = neighborsByIp,
                    localIps = localIps,
                    deviceAliasesByMac = aliasesByMac,
                    ipv4ByMac = ipv4ByMac,
                )
            }
        }

        ActiveConnectionsSnapshot(
            uploadTotal = connsResp.uploadTotal,
            downloadTotal = connsResp.downloadTotal,
            connections = resolved,
        )
    }

    fun setHotspotDeviceAlias(mac: String, alias: String?) {
        hotspotAliasStore.setAlias(mac, alias)
    }

    fun getHotspotDeviceAliases(): Map<String, String> = hotspotAliasStore.loadAll()

    suspend fun listDynamicRules(): DynamicRuleListResult = rpcClient.listDynamicRules()

    suspend fun applyDynamicRule(
        matchType: DynamicRuleMatchType,
        target: String,
        action: DynamicRuleAction,
        sourceLabel: String,
        prevAction: String,
        prevRule: String,
        closeMatchingConns: Boolean = true,
    ): DynamicRuleApplyResult = rpcClient.applyDynamicRule(
        DynamicRuleApplyParams(
            matchType = matchType,
            target = target,
            action = action,
            sourceLabel = sourceLabel,
            prevAction = prevAction,
            prevRule = prevRule,
            closeMatchingConns = closeMatchingConns,
        ),
    )

    suspend fun undoDynamicRule(
        recordId: String,
        closeMatchingConns: Boolean = true,
    ): DynamicRuleUndoResult = rpcClient.undoDynamicRule(recordId, closeMatchingConns)

    suspend fun resetDynamicRules(
        closeMatchingConns: Boolean = true,
    ): DynamicRuleResetResult = rpcClient.resetDynamicRules(closeMatchingConns)

    suspend fun promoteDynamicRule(
        recordId: String,
        closeMatchingConns: Boolean = true,
    ): DynamicRulePromoteResult = rpcClient.promoteDynamicRule(recordId, closeMatchingConns)

    suspend fun closeConnection(id: String) = gateway.closeConnection(id)

    suspend fun closeAllConnections() = gateway.closeAllConnections()

    companion object {
        private val DEFAULT_LOCAL_IPS = setOf("127.0.0.1", "::1")

        internal fun readDeviceLocalIps(): Set<String> {
            val result = HashSet<String>(DEFAULT_LOCAL_IPS)
            val ifaces = runCatching { NetworkInterface.getNetworkInterfaces() }.getOrNull() ?: return result
            while (ifaces.hasMoreElements()) {
                val iface = ifaces.nextElement()
                val addrs = iface.inetAddresses
                while (addrs.hasMoreElements()) {
                    val hostAddr = addrs.nextElement().hostAddress ?: continue
                    result.add(ConnectionResolver.normalizeIpKey(hostAddr))
                }
            }
            return result
        }
    }
}
