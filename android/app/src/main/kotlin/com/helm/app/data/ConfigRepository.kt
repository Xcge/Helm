package com.helm.app.data

import com.helm.app.core.ipc.MihomoGateway
import com.helm.app.core.ipc.MihomoRuleItem
import com.helm.app.core.ipc.HelmRpcClient
import com.helm.app.core.ipc.runSuspendCatching
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import com.helm.app.core.proto.ConfigGetResult
import com.helm.app.core.proto.ConfigRollbackResult
import com.helm.app.core.proto.ConfigSnapshotInfo
import com.helm.app.core.proto.ConfigSubGetResult
import com.helm.app.core.proto.ConfigSubSetParams
import com.helm.app.core.proto.ConfigTarget
import com.helm.app.core.proto.ConfigTxApplyParams
import com.helm.app.core.proto.ConfigTxApplyResult
import com.helm.app.core.proto.CoreState
import com.helm.app.core.proto.FirewallPhase
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/** Wi-Fi 自动旁路、热点共享与 IKE/NAT-T 穿透的结构化策略模型（对应 `helmd.toml`）。 */
data class NetworkPolicySettings(
    val sha256: String = "",
    val wifiControlEnable: Boolean = false,
    val bypassViaIptables: Boolean = true,
    val enableCellularProxy: Boolean = true,
    val enableWifiProxy: Boolean = true,
    val enableSsidFilter: Boolean = true,
    val enableMacFilter: Boolean = false,
    val wifiListMode: String = "blacklist",
    val blacklistWifiSsids: List<String> = emptyList(),
    val whitelistWifiSsids: List<String> = emptyList(),
    val blacklistWifiMacs: List<String> = emptyList(),
    val whitelistWifiMacs: List<String> = emptyList(),
    val enableApProxy: Boolean = true,
    val enableUsbProxy: Boolean = true,
    val enableBtProxy: Boolean = false,
    val tetherOffload: Boolean = false,
    val apBypassDns: String = "223.5.5.5",
    val bypassIkeNatt: Boolean = false,
) {
    /** 更新三个独立共享代理开关并联动计算硬件卸载：`!(ap || usb || bt)`。 */
    fun withShareToggles(
        ap: Boolean = enableApProxy,
        usb: Boolean = enableUsbProxy,
        bt: Boolean = enableBtProxy,
    ): NetworkPolicySettings = copy(
        enableApProxy = ap,
        enableUsbProxy = usb,
        enableBtProxy = bt,
        tetherOffload = !(ap || usb || bt),
    )
}

/** Mihomo 规则集提供者摘要。 */
data class RuleProviderUi(
    val name: String,
    val behavior: String,
    val vehicleType: String,
    val ruleCount: Int,
    val updatedAt: String,
)

/**
 * 配置事务（预检/快照/回滚）、订阅区块无损编辑、Wi-Fi/热点策略及 Mihomo 规则集仓库。
 */
class ConfigRepository(
    private val rpcClient: HelmRpcClient,
    private val mihomoGateway: MihomoGateway,
    private val signingInfoProvider: SigningInfoProvider? = null,
) {
    suspend fun getConfig(target: ConfigTarget): ConfigGetResult = rpcClient.getConfig(target)

    suspend fun applyConfig(
        target: ConfigTarget,
        content: String,
        dryRun: Boolean,
        expectedSha256: String?,
        reason: String?,
    ): ConfigTxApplyResult = rpcClient.applyConfigTx(
        ConfigTxApplyParams(
            target = target,
            content = content,
            dryRun = dryRun,
            expectedSha256 = expectedSha256,
            reason = reason,
        ),
    )

    suspend fun listSnapshots(target: ConfigTarget): List<ConfigSnapshotInfo> =
        rpcClient.listSnapshots(target)

    suspend fun rollback(target: ConfigTarget, snapshotId: String?): ConfigRollbackResult =
        rpcClient.rollbackConfig(target, snapshotId)

    /** 若防火墙或代理核心正在运行，则触发 `firewall.renew` 让新的 `helmd.toml` 立即生效。 */
    suspend fun renewFirewallIfRunning(): Boolean {
        val status = runSuspendCatching { rpcClient.getStatus() }.getOrNull() ?: return false
        if (status.firewallPhase == FirewallPhase.READY || status.coreState == CoreState.RUNNING) {
            rpcClient.firewallAction("renew")
            return true
        }
        return false
    }

    suspend fun getSubBlock(): ConfigSubGetResult = rpcClient.getSubBlock()

    suspend fun setSubBlock(
        block: String,
        dryRun: Boolean,
        expectedSha256: String?,
        reason: String?,
    ): ConfigTxApplyResult = rpcClient.setSubBlock(
        ConfigSubSetParams(
            block = block,
            dryRun = dryRun,
            expectedSha256 = expectedSha256,
            reason = reason,
        ),
    )

    /** 从 `helmd.toml` 解析 Wi-Fi 旁路、热点共享与 IKE/NAT-T 穿透策略。 */
    suspend fun loadNetworkPolicySettings(): NetworkPolicySettings {
        val cfg = rpcClient.getConfig(ConfigTarget.HELMD)
        val t = cfg.content
        val enableApProxy = HelmdTomlPatcher.readValue(t, "hotspot", "enable_ap_proxy") != "false"
        val enableUsbProxy = HelmdTomlPatcher.readValue(t, "hotspot", "enable_usb_proxy") != "false"
        val enableBtProxy = HelmdTomlPatcher.readValue(t, "hotspot", "enable_bt_proxy") == "true"
        return NetworkPolicySettings(
            sha256 = cfg.sha256,
            wifiControlEnable = HelmdTomlPatcher.readValue(t, "network_control", "enable") == "true",
            bypassViaIptables = HelmdTomlPatcher.readValue(t, "network_control", "bypass_via_iptables") != "false",
            enableCellularProxy = HelmdTomlPatcher.readValue(t, "network_control", "enable_cellular_proxy") != "false",
            enableWifiProxy = HelmdTomlPatcher.readValue(t, "network_control", "enable_wifi_proxy") != "false",
            enableSsidFilter = HelmdTomlPatcher.readValue(t, "network_control", "enable_ssid_filter") != "false",
            enableMacFilter = HelmdTomlPatcher.readValue(t, "network_control", "enable_mac_filter") == "true",
            wifiListMode = (HelmdTomlPatcher.readValue(t, "network_control", "wifi_list_mode") ?: "blacklist").lowercase(),
            blacklistWifiSsids = HelmdTomlPatcher.readStringArray(t, "network_control", "blacklist_wifi_ssids"),
            whitelistWifiSsids = HelmdTomlPatcher.readStringArray(t, "network_control", "whitelist_wifi_ssids"),
            blacklistWifiMacs = HelmdTomlPatcher.readStringArray(t, "network_control", "blacklist_wifi_macs"),
            whitelistWifiMacs = HelmdTomlPatcher.readStringArray(t, "network_control", "whitelist_wifi_macs"),
            enableApProxy = enableApProxy,
            enableUsbProxy = enableUsbProxy,
            enableBtProxy = enableBtProxy,
            tetherOffload = !(enableApProxy || enableUsbProxy || enableBtProxy),
            apBypassDns = HelmdTomlPatcher.readValue(t, "hotspot", "ap_bypass_dns") ?: "223.5.5.5",
            bypassIkeNatt = HelmdTomlPatcher.readValue(t, "routing", "bypass_ike_natt") == "true",
        )
    }

    /** 原子提交 Wi-Fi 旁路、热点与 IKE 穿透策略，若防火墙处于 `READY` 则自动 `firewall.renew`。 */
    suspend fun saveNetworkPolicySettings(
        settings: NetworkPolicySettings,
        reason: String = "更新 Wi-Fi 与热点策略",
    ): NetworkPolicySettings {
        val current = rpcClient.getConfig(ConfigTarget.HELMD)
        val updates = buildList {
            add(Triple("network_control", "enable", settings.wifiControlEnable.toString()))
            add(Triple("network_control", "bypass_via_iptables", settings.bypassViaIptables.toString()))
            add(Triple("network_control", "enable_cellular_proxy", settings.enableCellularProxy.toString()))
            add(Triple("network_control", "enable_wifi_proxy", settings.enableWifiProxy.toString()))
            add(Triple("network_control", "enable_ssid_filter", settings.enableSsidFilter.toString()))
            add(Triple("network_control", "enable_mac_filter", settings.enableMacFilter.toString()))
            add(Triple("network_control", "wifi_list_mode", HelmdTomlPatcher.formatString(settings.wifiListMode)))
            add(Triple("network_control", "blacklist_wifi_ssids", HelmdTomlPatcher.formatStringArray(settings.blacklistWifiSsids)))
            add(Triple("network_control", "whitelist_wifi_ssids", HelmdTomlPatcher.formatStringArray(settings.whitelistWifiSsids)))
            add(Triple("network_control", "blacklist_wifi_macs", HelmdTomlPatcher.formatStringArray(settings.blacklistWifiMacs)))
            add(Triple("network_control", "whitelist_wifi_macs", HelmdTomlPatcher.formatStringArray(settings.whitelistWifiMacs)))
            val effectiveTetherOffload = !(settings.enableApProxy || settings.enableUsbProxy || settings.enableBtProxy)
            add(Triple("hotspot", "enable_ap_proxy", settings.enableApProxy.toString()))
            add(Triple("hotspot", "enable_usb_proxy", settings.enableUsbProxy.toString()))
            add(Triple("hotspot", "enable_bt_proxy", settings.enableBtProxy.toString()))
            add(Triple("hotspot", "tether_offload", effectiveTetherOffload.toString()))
            val dnsTrimmed = settings.apBypassDns.trim()
            if (dnsTrimmed.isNotEmpty()) {
                add(Triple("hotspot", "ap_bypass_dns", HelmdTomlPatcher.formatString(dnsTrimmed)))
            }
            add(Triple("routing", "bypass_ike_natt", settings.bypassIkeNatt.toString()))
        }

        val patched = HelmdTomlPatcher.patchValues(current.content, updates)
        rpcClient.applyConfigTx(
            ConfigTxApplyParams(
                target = ConfigTarget.HELMD,
                content = patched,
                expectedSha256 = current.sha256,
                reason = reason,
            ),
        )

        val status = runSuspendCatching { rpcClient.getStatus() }.getOrNull()
        if (!settings.wifiControlEnable) {
            runSuspendCatching { rpcClient.firewallAction("bypass_disable") }
        }
        if (status?.firewallPhase == FirewallPhase.READY) {
            rpcClient.firewallAction("renew")
        }
        return loadNetworkPolicySettings()
    }

    suspend fun fetchMihomoRules(): List<MihomoRuleItem> = mihomoGateway.getRules().rules

    suspend fun fetchRuleProviders(): List<RuleProviderUi> {
        val root = mihomoGateway.getRuleProviders()
        val providersObj = root["providers"]?.jsonObject ?: return emptyList()
        return providersObj.entries.map { (name, elem) ->
            val obj = elem.jsonObject
            RuleProviderUi(
                name = name,
                behavior = obj["behavior"]?.jsonPrimitive?.content.orEmpty(),
                vehicleType = obj["vehicleType"]?.jsonPrimitive?.content.orEmpty(),
                ruleCount = obj["ruleCount"]?.jsonPrimitive?.intOrNull ?: 0,
                updatedAt = obj["updatedAt"]?.jsonPrimitive?.content.orEmpty(),
            )
        }.sortedBy { it.name }
    }

    suspend fun updateRuleProvider(name: String) = mihomoGateway.updateRuleProvider(name)

    /** 检查当前 APK 的包名与签名 SHA-256 是否已登记在 `helmd.toml` `[ipc]` 安全白名单中。 */
    suspend fun loadIpcWhitelistStatus(): IpcWhitelistStatus {
        val identity = withContext(Dispatchers.IO) {
            signingInfoProvider?.currentAppIdentity()
        }
            ?: AppSigningIdentity(
                packageName = "com.helm.app",
                certSha256List = emptyList(),
                error = "未提供签名信息读取器",
            )
        val cfg = rpcClient.getConfig(ConfigTarget.HELMD)
        return IpcWhitelistPatcher.inspectFromToml(
            helmdToml = cfg.content,
            helmdSha256 = cfg.sha256,
            identity = identity,
        )
    }

    /**
     * 通过 `config.tx_apply` 原子事务将当前 APK 包名与证书 SHA-256 写入 `helmd.toml` `[ipc]` 白名单，
     * `helmd` 提交后立即刷新内存中的 IPC 鉴权配置，后续 UDS 连接可免 Root 放行。
     */
    suspend fun enrollCurrentAppToIpcWhitelist(bindCert: Boolean = true): IpcWhitelistStatus {
        val identity = withContext(Dispatchers.IO) {
            signingInfoProvider?.currentAppIdentity()
        }
            ?: throw IllegalStateException("未配置 APK 签名读取器，无法获取自身证书指纹")
        val current = rpcClient.getConfig(ConfigTarget.HELMD)
        val certToBind = if (bindCert) identity.primarySha256 else null
        val patched = IpcWhitelistPatcher.patchWhitelistIntoToml(
            helmdToml = current.content,
            packageName = identity.packageName,
            certSha256 = certToBind,
        )
        rpcClient.applyConfigTx(
            ConfigTxApplyParams(
                target = ConfigTarget.HELMD,
                content = patched,
                expectedSha256 = current.sha256,
                reason = "将 ${identity.packageName} 写入 IPC 安全白名单",
            ),
        )
        // 写入成功后主动断开旧的 Root 降级连接并重连，即时切换并验证 UDS 免 Root 直连
        runSuspendCatching {
            rpcClient.disconnect()
            rpcClient.ensureConnected()
        }
        return loadIpcWhitelistStatus()
    }
}
