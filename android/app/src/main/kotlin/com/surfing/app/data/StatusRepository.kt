package com.surfing.app.data

import com.surfing.app.core.ipc.ConnectionState
import com.surfing.app.core.ipc.SurfRpcClient
import com.surfing.app.core.ipc.runSuspendCatching
import com.surfing.app.core.proto.ConfigTarget
import com.surfing.app.core.proto.ConfigTxApplyParams
import com.surfing.app.core.proto.CoreState
import com.surfing.app.core.proto.DaemonEvent
import com.surfing.app.core.proto.FirewallPhase
import com.surfing.app.core.proto.StatusSnapshot
import com.surfing.app.core.proto.WifiStatusResult
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow

/** 透明代理运行方式 UI 选项（其中 `TUN` 映射为 `surfd.toml` 的 `proxy.mode = "core"`）。 */
enum class ProxyMethodOption(val label: String) {
    TPROXY("TPROXY"),
    REDIRECT("REDIRECT"),
    MIXED("MIXED"),
    TUN("TUN"),
}

/**
 * 系统运行状态、启停控制、门控快切与基础代理开关仓库。
 * 零后台轮询：首屏拉取快照后订阅 `surfd` 实时事件流同步变更。
 */
class StatusRepository(
    private val rpcClient: SurfRpcClient,
) {
    val connectionState: StateFlow<ConnectionState> = rpcClient.connectionState
    val events: SharedFlow<DaemonEvent> = rpcClient.events

    suspend fun connectAndSubscribe(): ConnectionState.Connected {
        val current = rpcClient.connectionState.value
        if (current is ConnectionState.Connected && current.isOfflineFallback) {
            rpcClient.tryUpgradeToPrimary()
        }
        val conn = rpcClient.ensureConnected()
        runCatching {
            rpcClient.subscribeEvents(
                topics = listOf(
                    "core.state",
                    "core.rolled_back",
                    "firewall.phase",
                    "network.changed",
                    "log.line",
                ),
            )
        }
        return conn
    }

    suspend fun fetchStatus(): StatusSnapshot = rpcClient.getStatus()

    suspend fun fetchWifiStatus(): WifiStatusResult = rpcClient.getWifiStatus()

    /** 查询 `surfd.toml` 中 `[network_control].enable` 当前配置值。 */
    suspend fun isWifiControlEnabled(): Boolean {
        val cfg = rpcClient.getConfig(ConfigTarget.SURFD)
        return SurfdTomlPatcher.readValue(cfg.content, "network_control", "enable") == "true"
    }

    /**
     * 代理总开关：
     * - 开启：先 `service.start` 拉起核心，再 `firewall.enable` 挂载规则；
     * - 关闭：先 `firewall.disable` 清零规则防断网，再 `service.stop` 停止核心。
     */
    suspend fun setMasterEnabled(enabled: Boolean): StatusSnapshot {
        if (enabled) {
            rpcClient.serviceAction("start")
            rpcClient.firewallAction("enable")
        } else {
            // 严禁吞掉 firewall.disable 错误：若规则未成功卸载直接停核会导致全机断网
            rpcClient.firewallAction("disable")
            rpcClient.serviceAction("stop")
        }
        return rpcClient.getStatus()
    }

    /** `SURF_GATE` 门控快切（不拆常驻链、不重启核心）。 */
    suspend fun setGateArmed(armed: Boolean): StatusSnapshot {
        rpcClient.firewallAction(if (armed) "arm" else "disarm")
        return rpcClient.getStatus()
    }

    /** 重启 `mihomo` 核心并按需刷新状态。 */
    suspend fun restartCore(): StatusSnapshot {
        rpcClient.serviceAction("restart")
        return rpcClient.getStatus()
    }

    /**
     * 切换透明代理方式（`TPROXY` / `REDIRECT` / `MIXED` / `TUN`）：
     * 走完整 `config.tx_apply` 事务（带 `expected_sha256` 乐观锁与校验），
     * 若防火墙当前处于 `READY` 状态则同步 `firewall.renew` 立即生效。
     */
    suspend fun setProxyMethod(option: ProxyMethodOption): StatusSnapshot {
        val current = rpcClient.getConfig(ConfigTarget.SURFD)
        val currentMode = SurfdTomlPatcher.readValue(current.content, "proxy", "mode") ?: "blacklist"

        val updates = when (option) {
            ProxyMethodOption.TUN -> listOf(
                Triple("proxy", "mode", "\"core\""),
            )
            ProxyMethodOption.TPROXY,
            ProxyMethodOption.REDIRECT,
            ProxyMethodOption.MIXED -> buildList {
                add(Triple("proxy", "method", "\"${option.name}\""))
                if (currentMode.equals("core", ignoreCase = true)) {
                    add(Triple("proxy", "mode", "\"blacklist\""))
                }
            }
        }
        val nextToml = SurfdTomlPatcher.patchValues(current.content, updates)
        rpcClient.applyConfigTx(
            ConfigTxApplyParams(
                target = ConfigTarget.SURFD,
                content = nextToml,
                expectedSha256 = current.sha256,
                reason = "切换透明代理方式为 ${option.label}",
            ),
        )
        val snapshot = rpcClient.getStatus()
        if (snapshot.firewallPhase == FirewallPhase.READY || snapshot.coreState == CoreState.RUNNING) {
            rpcClient.firewallAction("renew")
        }
        return rpcClient.getStatus()
    }

    /** 切换 IPv6 透明代理并按需重建防火墙规则。 */
    suspend fun setIpv6Enabled(enabled: Boolean): StatusSnapshot {
        val current = rpcClient.getConfig(ConfigTarget.SURFD)
        val nextToml = SurfdTomlPatcher.patchSingleValue(
            current.content,
            section = "routing",
            key = "ipv6",
            valueLiteral = enabled.toString(),
        )
        rpcClient.applyConfigTx(
            ConfigTxApplyParams(
                target = ConfigTarget.SURFD,
                content = nextToml,
                expectedSha256 = current.sha256,
                reason = if (enabled) "开启 IPv6 透明代理" else "关闭 IPv6 透明代理",
            ),
        )
        val snapshot = rpcClient.getStatus()
        if (snapshot.firewallPhase == FirewallPhase.READY) {
            rpcClient.firewallAction("renew")
        }
        return rpcClient.getStatus()
    }

    /** 切换 Wi-Fi 自动旁路总开关（`[network_control].enable`）。 */
    suspend fun setWifiControlEnabled(enabled: Boolean): StatusSnapshot {
        val current = rpcClient.getConfig(ConfigTarget.SURFD)
        val nextToml = SurfdTomlPatcher.patchSingleValue(
            current.content,
            section = "network_control",
            key = "enable",
            valueLiteral = enabled.toString(),
        )
        rpcClient.applyConfigTx(
            ConfigTxApplyParams(
                target = ConfigTarget.SURFD,
                content = nextToml,
                expectedSha256 = current.sha256,
                reason = if (enabled) "开启 Wi-Fi 自动旁路" else "关闭 Wi-Fi 自动旁路",
            ),
        )
        if (!enabled) {
            runCatching { rpcClient.firewallAction("bypass_disable") }
        }
        return rpcClient.getStatus()
    }

    companion object {
        /** 将 `StatusSnapshot` 映射为 UI 4 选 1 透明代理方式。 */
        fun resolveMethodOption(status: StatusSnapshot): ProxyMethodOption {
            if (status.proxyMode.equals("core", ignoreCase = true)) {
                return ProxyMethodOption.TUN
            }
            return when (status.proxyMethod.uppercase()) {
                "REDIRECT", "REDIRECT_FALLBACK" -> ProxyMethodOption.REDIRECT
                "MIXED" -> ProxyMethodOption.MIXED
                else -> ProxyMethodOption.TPROXY
            }
        }
    }
}
