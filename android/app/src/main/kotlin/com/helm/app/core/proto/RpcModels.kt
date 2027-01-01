package com.helm.app.core.proto

import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/** 统一 JSON 编解码配置：忽略未来未知字段、保留默认值、省略 null 字段以匹配 Rust serde。 */
@OptIn(ExperimentalSerializationApi::class)
val HelmJson: Json = Json {
    ignoreUnknownKeys = true
    encodeDefaults = true
    explicitNulls = false
    isLenient = true
}

/** 服务端能力位常量（对齐 `helm-proto::caps`）。 */
object DaemonCaps {
    const val TX_CONFIG = "tx_config"
    const val MIHOMO_PROXY = "mihomo_proxy"
    const val UID_BLOCK = "uid_block"
    const val WIFI_FILTER = "wifi_filter"
    const val EVENTS_STREAM = "events_stream"
    const val FIREWALL_GATE = "firewall_gate"
    const val DYNAMIC_RULES = "dynamic_rules"
    const val GROUP_COMPAT = "group_compat"
    const val UID_SYSTEM_FLAG = "uid_system_flag"
    const val CORE_SWITCH = "core_switch"
}

@Serializable
data class RpcRequest(
    val v: Int = FrameCodec.PROTO_VERSION,
    val id: Long,
    val method: String,
    val params: JsonElement? = null,
)

@Serializable
data class RpcError(
    val code: String,
    val message: String,
    val details: JsonElement? = null,
) {
    val errorCode: RpcErrorCode
        get() = RpcErrorCode.fromWire(code)
}

@Serializable
data class RpcResponse(
    val v: Int = FrameCodec.PROTO_VERSION,
    val id: Long,
    val result: JsonElement? = null,
    val error: RpcError? = null,
) {
    val isSuccess: Boolean get() = error == null
}

@Serializable
data class DaemonEvent(
    val v: Int = FrameCodec.PROTO_VERSION,
    val event: String,
    @SerialName("ts_ms") val tsMs: Long,
    val payload: JsonObject,
) {
    /** 将 `payload` 按 `kind` 字段安全解码为强类型事件载荷，未知未来类型回退为 [DaemonEventPayload.Unknown]。 */
    fun parsePayload(): DaemonEventPayload {
        val kind = payload["kind"]?.jsonPrimitive?.content ?: return DaemonEventPayload.Unknown("", payload)
        return runCatching {
            when (kind) {
                "core_state_changed" -> HelmJson.decodeFromJsonElement(
                    DaemonEventPayload.CoreStateChanged.serializer(),
                    payload,
                )
                "firewall_phase_changed" -> HelmJson.decodeFromJsonElement(
                    DaemonEventPayload.FirewallPhaseChanged.serializer(),
                    payload,
                )
                "network_changed" -> HelmJson.decodeFromJsonElement(
                    DaemonEventPayload.NetworkChanged.serializer(),
                    payload,
                )
                "log_line" -> HelmJson.decodeFromJsonElement(
                    DaemonEventPayload.LogLine.serializer(),
                    payload,
                )
                "mihomo_stream" -> HelmJson.decodeFromJsonElement(
                    DaemonEventPayload.MihomoStream.serializer(),
                    payload,
                )
                "core_rolled_back" -> HelmJson.decodeFromJsonElement(
                    DaemonEventPayload.CoreRolledBack.serializer(),
                    payload,
                )
                else -> DaemonEventPayload.Unknown(kind, payload)
            }
        }.getOrElse {
            DaemonEventPayload.Unknown(kind, payload)
        }
    }
}

/** 服务端下行消息联合体（`id` 存在为响应，`event` 存在为事件，字段互斥无歧义）。 */
sealed interface ServerMessage {
    data class ResponseMsg(val response: RpcResponse) : ServerMessage
    data class EventMsg(val event: DaemonEvent) : ServerMessage

    companion object {
        fun decode(rawJson: String): ServerMessage {
            val obj = HelmJson.parseToJsonElement(rawJson).jsonObject
            return when {
                "event" in obj -> EventMsg(HelmJson.decodeFromJsonElement(DaemonEvent.serializer(), obj))
                "id" in obj -> ResponseMsg(HelmJson.decodeFromJsonElement(RpcResponse.serializer(), obj))
                else -> throw IllegalArgumentException("无法识别的服务端帧（既不含 id 也不含 event）")
            }
        }
    }
}

@Serializable
data class HelloParams(
    @SerialName("client_name") val clientName: String,
    @SerialName("client_ver") val clientVer: String,
    @SerialName("requested_caps") val requestedCaps: List<String> = emptyList(),
)

@Serializable
data class HelloResult(
    @SerialName("proto_ver") val protoVer: Int,
    @SerialName("daemon_ver") val daemonVer: String,
    val caps: List<String> = emptyList(),
)

@Serializable
enum class CoreState {
    @SerialName("stopped") STOPPED,
    @SerialName("starting") STARTING,
    @SerialName("running") RUNNING,
    @SerialName("degraded") DEGRADED,
    @SerialName("stopping") STOPPING,
}

@Serializable
enum class FirewallPhase {
    @SerialName("stopped") STOPPED,
    @SerialName("building") BUILDING,
    @SerialName("ready") READY,
    @SerialName("stopping") STOPPING,
    @SerialName("failed") FAILED,
}

@Serializable
enum class GateState {
    @SerialName("unknown") UNKNOWN,
    @SerialName("armed") ARMED,
    @SerialName("disarmed") DISARMED,
}

@Serializable
data class StatusSnapshot(
    @SerialName("daemon_ver") val daemonVer: String,
    @SerialName("daemon_pid") val daemonPid: Int,
    @SerialName("uptime_secs") val uptimeSecs: Long,
    @SerialName("core_state") val coreState: CoreState,
    @SerialName("core_pid") val corePid: Int? = null,
    @SerialName("core_rss_kb") val coreRssKb: Long? = null,
    @SerialName("firewall_phase") val firewallPhase: FirewallPhase,
    @SerialName("gate_state") val gateState: GateState,
    @SerialName("proxy_method") val proxyMethod: String,
    @SerialName("proxy_mode") val proxyMode: String,
    @SerialName("ipv6_enabled") val ipv6Enabled: Boolean,
    @SerialName("wifi_bypassed") val wifiBypassed: Boolean,
    @SerialName("manual_mode") val manualMode: Boolean,
    @SerialName("module_disabled") val moduleDisabled: Boolean,
    @SerialName("core_engine") val coreEngine: String = "mihomo",
    @SerialName("core_version") val coreVersion: String? = null,
    @SerialName("available_engines") val availableEngines: List<String> = emptyList(),
    @SerialName("core_switch_state") val coreSwitchState: String = "idle",
)

@Serializable
data class CoreSwitchParams(
    @SerialName("target_engine") val targetEngine: String,
    @SerialName("verify_timeout_ms") val verifyTimeoutMs: Long? = null,
    @SerialName("auto_rollback") val autoRollback: Boolean? = null,
)

@Serializable
data class CoreSwitchResult(
    @SerialName("active_engine") val activeEngine: String,
    @SerialName("previous_engine") val previousEngine: String,
    @SerialName("core_pid") val corePid: Int,
    @SerialName("elapsed_ms") val elapsedMs: Long,
    @SerialName("rolled_back") val rolledBack: Boolean = false,
    val reason: String? = null,
)

@Serializable
data class CoreEngineInfo(
    val engine: String,
    @SerialName("bin_path") val binPath: String,
    val available: Boolean,
    val active: Boolean,
    val sha256: String? = null,
    @SerialName("size_bytes") val sizeBytes: Long? = null,
    val version: String? = null,
)

@Serializable
data class CoreEnginesResult(
    @SerialName("active_engine") val activeEngine: String,
    @SerialName("switch_state") val switchState: String = "idle",
    val engines: List<CoreEngineInfo> = emptyList(),
)

@Serializable
data class FirewallCheckResult(
    val ok: Boolean,
    val phase: FirewallPhase,
    val gate: GateState,
    val issues: List<String> = emptyList(),
    @SerialName("elapsed_ms") val elapsedMs: Long = 0,
)

@Serializable
data class FirewallRepairResult(
    val repaired: Boolean,
    val ok: Boolean,
    val phase: FirewallPhase,
    val gate: GateState,
    val method: String? = null,
    @SerialName("issues_before") val issuesBefore: List<String> = emptyList(),
    val warnings: List<String> = emptyList(),
    @SerialName("elapsed_ms") val elapsedMs: Long = 0,
)

@Serializable
enum class ConfigTarget {
    @SerialName("helmd") HELMD,
    @SerialName("clash") CLASH,
    @SerialName("block_list") BLOCK_LIST,
    @SerialName("hosts") HOSTS,
}

@Serializable
data class ConfigGetParams(val target: ConfigTarget)

@Serializable
data class ConfigGetResult(
    val target: ConfigTarget,
    val content: String,
    val sha256: String,
    @SerialName("active_snapshot_id") val activeSnapshotId: String? = null,
)

@Serializable
data class ConfigTxApplyParams(
    val target: ConfigTarget,
    val content: String,
    @SerialName("dry_run") val dryRun: Boolean = false,
    @SerialName("expected_sha256") val expectedSha256: String? = null,
    val reason: String? = null,
    @SerialName("normalize_groups") val normalizeGroups: Boolean = true,
)

@Serializable
enum class ConfigTxStatus {
    @SerialName("validated") VALIDATED,
    @SerialName("committed") COMMITTED,
    @SerialName("rolled_back") ROLLED_BACK,
}

@Serializable
data class ConfigTxApplyResult(
    @SerialName("tx_id") val txId: String,
    val status: ConfigTxStatus,
    @SerialName("snapshot_id") val snapshotId: String? = null,
    val warnings: List<String> = emptyList(),
)

@Serializable
data class ConfigRollbackParams(
    val target: ConfigTarget,
    @SerialName("snapshot_id") val snapshotId: String? = null,
)

@Serializable
data class ConfigRollbackResult(
    @SerialName("restored_snapshot_id") val restoredSnapshotId: String,
    @SerialName("restored_sha256") val restoredSha256: String,
)

@Serializable
data class ConfigSnapshotInfo(
    @SerialName("snapshot_id") val snapshotId: String,
    val target: ConfigTarget,
    @SerialName("created_ts_ms") val createdTsMs: Long,
    @SerialName("size_bytes") val sizeBytes: Long,
    val reason: String? = null,
)

@Serializable
data class ConfigAuditWarning(
    val code: String,
    val message: String,
)

@Serializable
data class ConfigAuditResult(
    val ok: Boolean,
    @SerialName("helmd_warnings") val helmdWarnings: List<ConfigAuditWarning> = emptyList(),
    @SerialName("clash_findings") val clashFindings: List<String> = emptyList(),
    @SerialName("port_mismatches") val portMismatches: List<String> = emptyList(),
    @SerialName("has_external_ui") val hasExternalUi: Boolean = false,
    @SerialName("insecure_controller_listen") val insecureControllerListen: Boolean = false,
    @SerialName("empty_secret") val emptySecret: Boolean = false,
    @SerialName("external_controller") val externalController: String? = null,
)

@Serializable
data class ConfigSubGetResult(
    val found: Boolean,
    val block: String? = null,
    @SerialName("clash_sha256") val clashSha256: String,
)

@Serializable
data class ConfigSubSetParams(
    val block: String,
    @SerialName("dry_run") val dryRun: Boolean = false,
    @SerialName("expected_sha256") val expectedSha256: String? = null,
    val reason: String? = null,
)

@Serializable
data class AppsListUidsParams(
    val users: List<Int> = emptyList(),
)

@Serializable
data class AppUidEntry(
    @SerialName("package_name") val packageName: String,
    @SerialName("app_id") val appId: Int,
    @SerialName("user_id") val userId: Int,
    @SerialName("effective_uid") val effectiveUid: Int,
    @SerialName("is_system") val isSystem: Boolean? = null,
)

@Serializable
data class SetProxyFilterParams(
    @SerialName("proxy_mode") val proxyMode: String,
    @SerialName("user_packages_list") val userPackagesList: List<String>,
    @SerialName("gid_list") val gidList: List<String> = emptyList(),
    @SerialName("apply_now") val applyNow: Boolean = true,
)

@Serializable
data class SetBlockListParams(
    val packages: List<String>,
    @SerialName("apply_now") val applyNow: Boolean = true,
)

@Serializable
data class MihomoProxyHttpParams(
    val method: String,
    val path: String,
    val headers: Map<String, String> = emptyMap(),
    val body: String? = null,
)

@Serializable
data class MihomoProxyHttpResult(
    val status: Int,
    val headers: Map<String, String> = emptyMap(),
    val body: String = "",
)

@Serializable
data class MihomoProxyWsParams(
    val path: String,
    @SerialName("interval_ms") val intervalMs: Long? = null,
)

@Serializable
data class MihomoProxyWsStartResult(
    @SerialName("stream_id") val streamId: String,
    val path: String,
)

@Serializable
data class MihomoProxyWsStopParams(
    @SerialName("stream_id") val streamId: String,
)

@Serializable
enum class LogChannel {
    @SerialName("helmd") HELMD,
    @SerialName("mihomo") MIHOMO,
    @SerialName("firewall") FIREWALL,
    @SerialName("watch") WATCH,
}

@Serializable
enum class LogTailChannel {
    @SerialName("helmd") HELMD,
    @SerialName("mihomo") MIHOMO,
    @SerialName("mihomo_error") MIHOMO_ERROR,
}

@Serializable
data class LogsTailParams(
    val channel: LogTailChannel,
    @SerialName("max_lines") val maxLines: Int? = 200,
)

@Serializable
data class LogsTailResult(
    val channel: LogTailChannel,
    val lines: List<String> = emptyList(),
    val truncated: Boolean = false,
)

@Serializable
data class WifiStatusResult(
    val connected: Boolean,
    val ssid: String? = null,
    val bssid: String? = null,
    @SerialName("wifi_bypassed") val wifiBypassed: Boolean = false,
    @SerialName("network_control_enabled") val networkControlEnabled: Boolean = false,
)

@Serializable
data class NeighborEntry(
    val ip: String,
    val mac: String,
    val iface: String,
    val state: String,
)

@Serializable
data class NetworkNeighborsResult(
    val entries: List<NeighborEntry> = emptyList(),
)

@Serializable
enum class DynamicRuleMatchType(val wireLabel: String) {
    @SerialName("DOMAIN")
    DOMAIN("DOMAIN"),

    @SerialName("DOMAIN-SUFFIX")
    DOMAIN_SUFFIX("DOMAIN-SUFFIX"),

    @SerialName("IP-CIDR")
    IP_CIDR("IP-CIDR"),

    @SerialName("PROCESS-NAME")
    PROCESS_NAME("PROCESS-NAME"),
}

@Serializable
enum class DynamicRuleAction {
    @SerialName("DIRECT")
    DIRECT,

    @SerialName("PROXY")
    PROXY,
}

@Serializable
data class DynamicRuleRecord(
    val id: String,
    @SerialName("ts_ms") val tsMs: Long,
    val active: Boolean,
    @SerialName("source_label") val sourceLabel: String = "",
    @SerialName("match_type") val matchType: DynamicRuleMatchType,
    val target: String,
    @SerialName("prev_action") val prevAction: String = "",
    @SerialName("new_action") val newAction: DynamicRuleAction,
    @SerialName("prev_rule") val prevRule: String = "",
    @SerialName("rule_line") val ruleLine: String,
)

@Serializable
data class DynamicRuleListResult(
    val entries: List<DynamicRuleRecord> = emptyList(),
    @SerialName("direct_count") val directCount: Int = 0,
    @SerialName("proxy_count") val proxyCount: Int = 0,
)

@Serializable
data class DynamicRuleApplyParams(
    @SerialName("match_type") val matchType: DynamicRuleMatchType,
    val target: String,
    val action: DynamicRuleAction,
    @SerialName("source_label") val sourceLabel: String = "",
    @SerialName("prev_action") val prevAction: String = "",
    @SerialName("prev_rule") val prevRule: String = "",
    @SerialName("close_matching_conns") val closeMatchingConns: Boolean = true,
)

@Serializable
data class DynamicRuleApplyResult(
    val record: DynamicRuleRecord,
    val reloaded: Boolean = false,
    @SerialName("closed_conns") val closedConns: Int = 0,
)

@Serializable
data class DynamicRuleUndoParams(
    @SerialName("record_id") val recordId: String,
    @SerialName("close_matching_conns") val closeMatchingConns: Boolean = true,
)

@Serializable
data class DynamicRuleUndoResult(
    @SerialName("undone_id") val undoneId: String,
    val reloaded: Boolean = false,
    @SerialName("closed_conns") val closedConns: Int = 0,
)

@Serializable
data class DynamicRuleResetParams(
    @SerialName("close_matching_conns") val closeMatchingConns: Boolean = true,
)

@Serializable
data class DynamicRuleResetResult(
    @SerialName("cleared_count") val clearedCount: Int = 0,
    val reloaded: Boolean = false,
    @SerialName("closed_conns") val closedConns: Int = 0,
)

@Serializable
data class DynamicRulePromoteParams(
    @SerialName("record_id") val recordId: String,
    @SerialName("close_matching_conns") val closeMatchingConns: Boolean = true,
)

@Serializable
data class DynamicRulePromoteResult(
    @SerialName("promoted_id") val promotedId: String,
    @SerialName("rule_line") val ruleLine: String,
    val action: DynamicRuleAction,
    @SerialName("target_file") val targetFile: String,
    val reloaded: Boolean = false,
    @SerialName("closed_conns") val closedConns: Int = 0,
)

@Serializable
data class SubscribeEventsParams(
    val topics: List<String> = emptyList(),
    @SerialName("log_channels") val logChannels: List<LogChannel> = emptyList(),
)

sealed interface DaemonEventPayload {
    @Serializable
    data class CoreStateChanged(
        val state: CoreState,
        val pid: Int? = null,
    ) : DaemonEventPayload

    @Serializable
    data class FirewallPhaseChanged(
        val phase: FirewallPhase,
        val gate: GateState,
    ) : DaemonEventPayload

    @Serializable
    data class NetworkChanged(
        val summary: String,
        @SerialName("wifi_bypassed") val wifiBypassed: Boolean = false,
    ) : DaemonEventPayload

    @Serializable
    data class LogLine(
        val channel: LogChannel,
        val level: String,
        val line: String,
    ) : DaemonEventPayload

    @Serializable
    data class MihomoStream(
        @SerialName("stream_id") val streamId: String,
        val path: String,
        val payload: String,
    ) : DaemonEventPayload

    @Serializable
    data class CoreRolledBack(
        val from: String,
        val to: String,
        val reason: String,
    ) : DaemonEventPayload

    data class Unknown(
        val kind: String,
        val raw: JsonObject,
    ) : DaemonEventPayload
}

/** 将底层内核引擎标识格式化为 UI 展示名（`meow` -> `meow-rs`，其余默认 `mihomo`）。 */
fun formatCoreEngineLabel(engine: String?): String = when (engine?.trim()?.lowercase()) {
    "meow", "meow-rs" -> "meow-rs"
    else -> "mihomo"
}

/** 将运行时长（秒）格式化为简洁中文文本（供总览与诊断页共用）。 */
fun formatUptime(secs: Long): String {
    if (secs < 60) return "${secs}秒"
    val mins = (secs / 60) % 60
    val hours = secs / 3600
    return if (hours > 0) "${hours}小时 ${mins}分" else "${mins}分钟"
}
