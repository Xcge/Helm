package com.helm.app.core.ipc

import com.helm.app.BuildConfig
import com.helm.app.core.proto.AppUidEntry
import com.helm.app.core.proto.AppsListUidsParams
import com.helm.app.core.proto.ConfigAuditResult
import com.helm.app.core.proto.ConfigGetParams
import com.helm.app.core.proto.ConfigGetResult
import com.helm.app.core.proto.ConfigRollbackParams
import com.helm.app.core.proto.ConfigRollbackResult
import com.helm.app.core.proto.ConfigSnapshotInfo
import com.helm.app.core.proto.ConfigSubGetResult
import com.helm.app.core.proto.ConfigSubSetParams
import com.helm.app.core.proto.ConfigTarget
import com.helm.app.core.proto.ConfigTxApplyParams
import com.helm.app.core.proto.ConfigTxApplyResult
import com.helm.app.core.proto.CoreEnginesResult
import com.helm.app.core.proto.CoreSwitchParams
import com.helm.app.core.proto.CoreSwitchResult
import com.helm.app.core.proto.DaemonCaps
import com.helm.app.core.proto.DaemonEvent
import com.helm.app.core.proto.DynamicRuleApplyParams
import com.helm.app.core.proto.DynamicRuleApplyResult
import com.helm.app.core.proto.DynamicRuleListResult
import com.helm.app.core.proto.DynamicRulePromoteParams
import com.helm.app.core.proto.DynamicRulePromoteResult
import com.helm.app.core.proto.DynamicRuleResetParams
import com.helm.app.core.proto.DynamicRuleResetResult
import com.helm.app.core.proto.DynamicRuleUndoParams
import com.helm.app.core.proto.DynamicRuleUndoResult
import com.helm.app.core.proto.FirewallCheckResult
import com.helm.app.core.proto.FirewallRepairResult
import com.helm.app.core.proto.FrameCodec
import com.helm.app.core.proto.HelloParams
import com.helm.app.core.proto.HelloResult
import com.helm.app.core.proto.LogChannel
import com.helm.app.core.proto.LogTailChannel
import com.helm.app.core.proto.LogsTailParams
import com.helm.app.core.proto.LogsTailResult
import com.helm.app.core.proto.MihomoProxyHttpParams
import com.helm.app.core.proto.MihomoProxyHttpResult
import com.helm.app.core.proto.MihomoProxyWsParams
import com.helm.app.core.proto.MihomoProxyWsStartResult
import com.helm.app.core.proto.MihomoProxyWsStopParams
import com.helm.app.core.proto.NetworkNeighborsResult
import com.helm.app.core.proto.RpcErrorCode
import com.helm.app.core.proto.RpcRequest
import com.helm.app.core.proto.RpcResponse
import com.helm.app.core.proto.ServerMessage
import com.helm.app.core.proto.SetBlockListParams
import com.helm.app.core.proto.SetProxyFilterParams
import com.helm.app.core.proto.StatusSnapshot
import com.helm.app.core.proto.SubscribeEventsParams
import com.helm.app.core.proto.HelmJson
import com.helm.app.core.proto.WifiStatusResult
import java.io.IOException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.serialization.KSerializer
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject

/** 结构化 RPC 业务异常（携带与 Rust 一致的 [RpcErrorCode] 与中文可读信息）。 */
class HelmRpcException(
    val errorCode: RpcErrorCode,
    override val message: String,
    val details: JsonElement? = null,
    cause: Throwable? = null,
) : IOException(message, cause)

/** 客户端与守护进程之间的实时连接状态。 */
sealed interface ConnectionState {
    data object Disconnected : ConnectionState
    data object Connecting : ConnectionState
    data class Connected(
        val mode: TransportMode,
        val daemonVersion: String,
        val protoVersion: Int,
        val capabilities: Set<String>,
    ) : ConnectionState {
        val isOfflineFallback: Boolean get() = mode == TransportMode.ROOT_STDIO_OFFLINE
        fun hasCap(cap: String): Boolean = cap in capabilities
    }

    data class Error(val message: String) : ConnectionState
}

/**
 * 与 `helmd` 通信的核心单连接多路复用 RPC 客户端：
 * 1. 自动优先直连 UDS（免 Root），失败或收到 `E_UNAUTHORIZED` 自动降级 `su -c "helmctl rpc-stdio"`；
 * 2. 连接后自动执行 `hello` 握手并协商服务端能力位；
 * 3. 单条长连接并发多路复用 `Request`/`Response` 并持续分发实时 `DaemonEvent`；
 * 4. 切后台 5 秒后自动断开释放连接，杜绝后台常驻与资源占用。
 */
class HelmRpcClient(
    private val primaryFactory: HelmTransportFactory = UdsTransportFactory(),
    private val fallbackFactory: HelmTransportFactory? = RootStdioTransportFactory(),
    private val clientName: String = "helm-apk",
    private val clientVersion: String = BuildConfig.VERSION_NAME,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val backgroundDisconnectDelayMs: Long = 5_000L,
    private val offlineUpgradeIntervalMs: Long = DEFAULT_OFFLINE_UPGRADE_INTERVAL_MS,
) {
    private val scope = CoroutineScope(SupervisorJob() + ioDispatcher)
    private val connectMutex = Mutex()
    private val writeMutex = Mutex()
    private val nextId = AtomicLong(1L)
    private val pending = ConcurrentHashMap<Long, CompletableDeferred<RpcResponse>>()

    @Volatile
    private var activeConnection: HelmConnection? = null

    @Volatile
    private var readerJob: Job? = null

    @Volatile
    private var backgroundDisconnectJob: Job? = null

    @Volatile
    private var offlineUpgradeJob: Job? = null

    @Volatile
    private var isInBackground: Boolean = false

    @Volatile
    private var hasEverConnected: Boolean = false

    @Volatile
    private var lastEventSubscription: SubscribeEventsParams? = null

    private val _connectionState = MutableStateFlow<ConnectionState>(ConnectionState.Disconnected)
    val connectionState: StateFlow<ConnectionState> = _connectionState.asStateFlow()

    private val _events = MutableSharedFlow<DaemonEvent>(
        replay = 0,
        extraBufferCapacity = 128,
        onBufferOverflow = BufferOverflow.DROP_OLDEST,
    )
    val events: SharedFlow<DaemonEvent> = _events.asSharedFlow()

    /** 确保已建立连接并完成 `hello` 握手；若已在运行则直接复用。 */
    suspend fun ensureConnected(): ConnectionState.Connected {
        val current = _connectionState.value
        if (current is ConnectionState.Connected && activeConnection?.isOpen == true) {
            if (isInBackground && backgroundDisconnectJob?.isActive != true) {
                scheduleBackgroundDisconnect()
            }
            return current
        }

        val connected = connectMutex.withLock {
            val rechecked = _connectionState.value
            if (rechecked is ConnectionState.Connected && activeConnection?.isOpen == true) {
                return@withLock rechecked
            }
            _connectionState.value = ConnectionState.Connecting
            connectWithFallbackLocked()
        }
        if (isInBackground) {
            scheduleBackgroundDisconnect()
        }
        return connected
    }

    /**
     * 当前处于离线兜底或 Root 降级通道时，探测主通道 UDS 是否已就绪；
     * 若尚未就绪则静默保留现有连接不闪断，一旦就绪则无缝切换回 UDS 直连并恢复事件订阅。
     */
    suspend fun tryUpgradeToPrimary(): Boolean {
        val current = _connectionState.value
        if (current is ConnectionState.Connected &&
            current.mode == TransportMode.UDS_DIRECT &&
            activeConnection?.isOpen == true
        ) {
            return false
        }

        return connectMutex.withLock {
            val rechecked = _connectionState.value
            if (rechecked is ConnectionState.Connected &&
                rechecked.mode == TransportMode.UDS_DIRECT &&
                activeConnection?.isOpen == true
            ) {
                return@withLock false
            }

            val probeConn = try {
                withContext(ioDispatcher) { primaryFactory.open() }
            } catch (e: CancellationException) {
                throw e
            } catch (_: Throwable) {
                return@withLock false
            }

            teardownConnectionLocked("升级至 UDS 主通道")
            try {
                val upgraded = handshakeOpenConnectionLocked(probeConn)
                upgraded.mode == TransportMode.UDS_DIRECT
            } catch (e: CancellationException) {
                runCatching { probeConn.close() }
                throw e
            } catch (_: Throwable) {
                teardownConnectionLocked("UDS 主通道升级握手失败，保持降级通道")
                runCatching { probeConn.close() }
                runSuspendCatching { connectWithFallbackLocked() }
                false
            }
        }
    }

    /** 主动断开连接并清理全部未完成请求（不启动任何后台保活）。 */
    suspend fun disconnect() {
        backgroundDisconnectJob?.cancel()
        backgroundDisconnectJob = null
        offlineUpgradeJob?.cancel()
        offlineUpgradeJob = null
        connectMutex.withLock {
            disconnectLocked("客户端主动断开连接")
        }
    }

    /** 释放客户端内部协程作用域（供一次性短连接如快捷磁贴使用）。 */
    fun close() {
        backgroundDisconnectJob?.cancel()
        backgroundDisconnectJob = null
        offlineUpgradeJob?.cancel()
        offlineUpgradeJob = null
        scope.cancel()
    }

    /** 应用回到前台：取消待执行的后台断连任务；若此前因退后台已断开则自动轻量重连，若处于离线兜底则立即探测升级 UDS。 */
    fun onAppForeground() {
        isInBackground = false
        backgroundDisconnectJob?.cancel()
        backgroundDisconnectJob = null
        val cur = _connectionState.value
        if (hasEverConnected && cur is ConnectionState.Disconnected) {
            scope.launch {
                runSuspendCatching { ensureConnected() }
            }
        } else if (cur is ConnectionState.Connected && cur.isOfflineFallback) {
            scope.launch {
                val upgraded = runSuspendCatching { tryUpgradeToPrimary() }.getOrDefault(false)
                if (!upgraded && !isInBackground) {
                    scheduleOfflineUpgradeLoop()
                }
            }
        }
    }

    /** 应用切入后台：立即停止前台重连探测并延迟 [backgroundDisconnectDelayMs]（默认 5 秒）主动断开，确保零后台常驻。 */
    fun onAppBackground() {
        isInBackground = true
        offlineUpgradeJob?.cancel()
        offlineUpgradeJob = null
        scheduleBackgroundDisconnect()
    }

    private fun scheduleBackgroundDisconnect() {
        backgroundDisconnectJob?.cancel()
        backgroundDisconnectJob = scope.launch {
            delay(backgroundDisconnectDelayMs)
            connectMutex.withLock {
                // 二次校验：若等待期间用户已回到前台则放弃断连
                if (!isInBackground) return@withLock
                disconnectLocked("应用切后台自动断开连接")
            }
        }
    }

    private fun scheduleOfflineUpgradeLoop() {
        offlineUpgradeJob?.cancel()
        offlineUpgradeJob = null
        if (offlineUpgradeIntervalMs <= 0L || isInBackground) {
            return
        }
        offlineUpgradeJob = scope.launch {
            while (!isInBackground) {
                delay(offlineUpgradeIntervalMs)
                if (isInBackground) break
                val cur = _connectionState.value
                if (cur !is ConnectionState.Connected || !cur.isOfflineFallback) {
                    break
                }
                val upgraded = runSuspendCatching { tryUpgradeToPrimary() }.getOrDefault(false)
                if (upgraded) {
                    break
                }
            }
        }
    }

    private fun disconnectLocked(reason: String) {
        teardownConnectionLocked(reason)
        _connectionState.value = ConnectionState.Disconnected
    }

    /** 发送通用 RPC 请求并等待匹配响应；遇半开连接写失败自动重连重试 1 次。 */
    suspend fun call(
        method: String,
        params: JsonElement? = null,
        timeoutMs: Long = DEFAULT_RPC_TIMEOUT_MS,
    ): RpcResponse {
        ensureConnected()
        return try {
            sendRawCall(method, params, timeoutMs)
        } catch (e: WritePhaseException) {
            // 仅在写帧阶段尚未成功写出时拆链重连并重试 1 次，避免非幂等写操作重放
            connectMutex.withLock {
                if (activeConnection === e.failedConnection) {
                    teardownConnectionLocked("写帧失败，自动重连")
                    _connectionState.value = ConnectionState.Disconnected
                }
            }
            ensureConnected()
            sendRawCall(method, params, timeoutMs)
        }
    }

    /** 发送 RPC 请求并将 `result` 解码为目标强类型模型。 */
    suspend fun <T> callTyped(
        method: String,
        params: JsonElement? = null,
        deserializer: KSerializer<T>,
        timeoutMs: Long = DEFAULT_RPC_TIMEOUT_MS,
    ): T {
        val resp = call(method, params, timeoutMs)
        val result = resp.result
            ?: throw HelmRpcException(RpcErrorCode.E_INTERNAL, "接口 `$method` 返回空 result")
        return try {
            HelmJson.decodeFromJsonElement(deserializer, result)
        } catch (e: Exception) {
            throw HelmRpcException(
                RpcErrorCode.E_INTERNAL,
                "解析 `$method` 响应失败：${e.message}",
                cause = e,
            )
        }
    }

    // ==================== 业务 RPC 语义封装 ====================

    suspend fun getStatus(): StatusSnapshot =
        callTyped("status.get", null, StatusSnapshot.serializer())

    suspend fun getCoreEngines(): CoreEnginesResult =
        callTyped("core.engines", null, CoreEnginesResult.serializer())

    suspend fun switchCore(
        targetEngine: String,
        verifyTimeoutMs: Long? = null,
        autoRollback: Boolean? = true,
    ): CoreSwitchResult {
        val effectiveTimeoutMs = ((verifyTimeoutMs ?: 10_000L) + 15_000L).coerceAtLeast(25_000L)
        return callTyped(
            "core.switch",
            HelmJson.encodeToJsonElement(
                CoreSwitchParams.serializer(),
                CoreSwitchParams(
                    targetEngine = targetEngine,
                    verifyTimeoutMs = verifyTimeoutMs,
                    autoRollback = autoRollback,
                ),
            ),
            CoreSwitchResult.serializer(),
            timeoutMs = effectiveTimeoutMs,
        )
    }

    suspend fun getWifiStatus(): WifiStatusResult =
        callTyped("network.wifi_status", null, WifiStatusResult.serializer())

    suspend fun listNeighbors(): NetworkNeighborsResult =
        callTyped("network.neighbors", null, NetworkNeighborsResult.serializer())

    suspend fun listDynamicRules(): DynamicRuleListResult =
        callTyped("rules.dynamic_list", null, DynamicRuleListResult.serializer())

    suspend fun applyDynamicRule(params: DynamicRuleApplyParams): DynamicRuleApplyResult =
        callTyped(
            "rules.dynamic_apply",
            HelmJson.encodeToJsonElement(DynamicRuleApplyParams.serializer(), params),
            DynamicRuleApplyResult.serializer(),
            timeoutMs = 15_000L,
        )

    suspend fun undoDynamicRule(
        recordId: String,
        closeMatchingConns: Boolean = true,
    ): DynamicRuleUndoResult =
        callTyped(
            "rules.dynamic_undo",
            HelmJson.encodeToJsonElement(
                DynamicRuleUndoParams.serializer(),
                DynamicRuleUndoParams(
                    recordId = recordId,
                    closeMatchingConns = closeMatchingConns,
                ),
            ),
            DynamicRuleUndoResult.serializer(),
            timeoutMs = 15_000L,
        )

    suspend fun resetDynamicRules(closeMatchingConns: Boolean = true): DynamicRuleResetResult =
        callTyped(
            "rules.dynamic_reset",
            HelmJson.encodeToJsonElement(
                DynamicRuleResetParams.serializer(),
                DynamicRuleResetParams(closeMatchingConns = closeMatchingConns),
            ),
            DynamicRuleResetResult.serializer(),
            timeoutMs = 15_000L,
        )

    suspend fun promoteDynamicRule(
        recordId: String,
        closeMatchingConns: Boolean = true,
    ): DynamicRulePromoteResult =
        callTyped(
            "rules.dynamic_promote",
            HelmJson.encodeToJsonElement(
                DynamicRulePromoteParams.serializer(),
                DynamicRulePromoteParams(
                    recordId = recordId,
                    closeMatchingConns = closeMatchingConns,
                ),
            ),
            DynamicRulePromoteResult.serializer(),
            timeoutMs = 15_000L,
        )

    suspend fun subscribeEvents(
        topics: List<String> = emptyList(),
        logChannels: List<LogChannel> = emptyList(),
    ) {
        val sub = SubscribeEventsParams(topics = topics, logChannels = logChannels)
        lastEventSubscription = sub
        call(
            "events.subscribe",
            HelmJson.encodeToJsonElement(SubscribeEventsParams.serializer(), sub),
        )
    }

    suspend fun unsubscribeEvents() {
        lastEventSubscription = null
        call("events.unsubscribe", null)
    }

    suspend fun tailLogs(channel: LogTailChannel, maxLines: Int = 200): LogsTailResult =
        callTyped(
            "logs.tail",
            HelmJson.encodeToJsonElement(
                LogsTailParams.serializer(),
                LogsTailParams(channel = channel, maxLines = maxLines),
            ),
            LogsTailResult.serializer(),
        )

    suspend fun serviceAction(action: String): JsonObject =
        callTyped("service.$action", null, JsonObject.serializer(), timeoutMs = 15_000L)

    suspend fun firewallAction(action: String): JsonObject {
        val timeout = if (action == "enable" || action == "renew") 25_000L else 15_000L
        return callTyped("firewall.$action", null, JsonObject.serializer(), timeoutMs = timeout)
    }

    suspend fun checkFirewall(action: String = "check"): FirewallCheckResult =
        callTyped("firewall.$action", null, FirewallCheckResult.serializer(), timeoutMs = 10_000L)

    suspend fun repairFirewall(): FirewallRepairResult =
        callTyped("firewall.repair", null, FirewallRepairResult.serializer(), timeoutMs = 15_000L)

    suspend fun getConfig(target: ConfigTarget): ConfigGetResult =
        callTyped(
            "config.get",
            HelmJson.encodeToJsonElement(ConfigGetParams.serializer(), ConfigGetParams(target)),
            ConfigGetResult.serializer(),
        )

    suspend fun applyConfigTx(params: ConfigTxApplyParams): ConfigTxApplyResult =
        callTyped(
            "config.tx_apply",
            HelmJson.encodeToJsonElement(ConfigTxApplyParams.serializer(), params),
            ConfigTxApplyResult.serializer(),
            timeoutMs = CONFIG_TX_TIMEOUT_MS,
        )

    suspend fun listSnapshots(target: ConfigTarget): List<ConfigSnapshotInfo> =
        callTyped(
            "config.snapshots",
            HelmJson.encodeToJsonElement(ConfigGetParams.serializer(), ConfigGetParams(target)),
            ListSerializer(ConfigSnapshotInfo.serializer()),
        )

    suspend fun rollbackConfig(target: ConfigTarget, snapshotId: String? = null): ConfigRollbackResult =
        callTyped(
            "config.rollback",
            HelmJson.encodeToJsonElement(
                ConfigRollbackParams.serializer(),
                ConfigRollbackParams(target = target, snapshotId = snapshotId),
            ),
            ConfigRollbackResult.serializer(),
            timeoutMs = CONFIG_TX_TIMEOUT_MS,
        )

    suspend fun auditConfig(): ConfigAuditResult =
        callTyped("config.audit", null, ConfigAuditResult.serializer())

    suspend fun getSubBlock(): ConfigSubGetResult =
        callTyped("config.sub_get", null, ConfigSubGetResult.serializer())

    suspend fun setSubBlock(params: ConfigSubSetParams): ConfigTxApplyResult =
        callTyped(
            "config.sub_set",
            HelmJson.encodeToJsonElement(ConfigSubSetParams.serializer(), params),
            ConfigTxApplyResult.serializer(),
            timeoutMs = CONFIG_TX_TIMEOUT_MS,
        )

    suspend fun listAppUids(users: List<Int> = emptyList()): List<AppUidEntry> =
        callTyped(
            "apps.list_uids",
            if (users.isEmpty()) {
                null
            } else {
                HelmJson.encodeToJsonElement(
                    AppsListUidsParams.serializer(),
                    AppsListUidsParams(users),
                )
            },
            ListSerializer(AppUidEntry.serializer()),
        )

    suspend fun setProxyFilter(params: SetProxyFilterParams): JsonObject =
        callTyped(
            "apps.set_proxy_filter",
            HelmJson.encodeToJsonElement(SetProxyFilterParams.serializer(), params),
            JsonObject.serializer(),
            timeoutMs = 15_000L,
        )

    suspend fun setBlockList(params: SetBlockListParams): JsonObject =
        callTyped(
            "apps.set_block_list",
            HelmJson.encodeToJsonElement(SetBlockListParams.serializer(), params),
            JsonObject.serializer(),
            timeoutMs = 15_000L,
        )

    suspend fun proxyHttp(
        params: MihomoProxyHttpParams,
        timeoutMs: Long = DEFAULT_RPC_TIMEOUT_MS,
    ): MihomoProxyHttpResult =
        callTyped(
            "mihomo.proxy_http",
            HelmJson.encodeToJsonElement(MihomoProxyHttpParams.serializer(), params),
            MihomoProxyHttpResult.serializer(),
            timeoutMs = timeoutMs,
        )

    suspend fun startProxyWs(path: String, intervalMs: Long? = null): MihomoProxyWsStartResult =
        callTyped(
            "mihomo.proxy_ws",
            HelmJson.encodeToJsonElement(
                MihomoProxyWsParams.serializer(),
                MihomoProxyWsParams(path = path, intervalMs = intervalMs),
            ),
            MihomoProxyWsStartResult.serializer(),
        )

    suspend fun stopProxyWs(streamId: String): JsonObject =
        callTyped(
            "mihomo.proxy_ws_stop",
            HelmJson.encodeToJsonElement(
                MihomoProxyWsStopParams.serializer(),
                MihomoProxyWsStopParams(streamId = streamId),
            ),
            JsonObject.serializer(),
        )

    // ==================== 内部连接与多路复用核心 ====================

    private suspend fun connectWithFallbackLocked(): ConnectionState.Connected {
        teardownConnectionLocked("重建连接")

        val primaryErr: Throwable = try {
            return openAndHandshakeLocked(primaryFactory)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Throwable) {
            teardownConnectionLocked("主通道握手失败")
            e
        }

        val fb = fallbackFactory
        if (fb == null) {
            val msg = primaryErr.message ?: "连接主通道失败"
            _connectionState.value = ConnectionState.Error(msg)
            throw primaryErr
        }

        return try {
            openAndHandshakeLocked(fb)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Throwable) {
            teardownConnectionLocked("降级通道握手失败")
            val msg = "UDS 与 Root 降级通道均不可用（UDS：${primaryErr.message}；Root：${e.message}）"
            _connectionState.value = ConnectionState.Error(msg)
            throw IOException(msg, e)
        }
    }

    private suspend fun openAndHandshakeLocked(factory: HelmTransportFactory): ConnectionState.Connected {
        val conn = withContext(ioDispatcher) { factory.open() }
        return handshakeOpenConnectionLocked(conn)
    }

    private suspend fun handshakeOpenConnectionLocked(conn: HelmConnection): ConnectionState.Connected {
        activeConnection = conn
        startReaderLoop(conn)

        val helloParams = HelloParams(
            clientName = clientName,
            clientVer = clientVersion,
            requestedCaps = listOf(
                DaemonCaps.TX_CONFIG,
                DaemonCaps.MIHOMO_PROXY,
                DaemonCaps.UID_BLOCK,
                DaemonCaps.WIFI_FILTER,
                DaemonCaps.EVENTS_STREAM,
                DaemonCaps.FIREWALL_GATE,
                DaemonCaps.DYNAMIC_RULES,
                DaemonCaps.GROUP_COMPAT,
                DaemonCaps.UID_SYSTEM_FLAG,
                DaemonCaps.CORE_SWITCH,
            ),
        )
        val resp = sendRawCall(
            method = "hello",
            params = HelmJson.encodeToJsonElement(HelloParams.serializer(), helloParams),
            timeoutMs = HANDSHAKE_TIMEOUT_MS,
        )
        val hello = resp.result?.let { HelmJson.decodeFromJsonElement(HelloResult.serializer(), it) }
            ?: throw HelmRpcException(RpcErrorCode.E_INTERNAL, "hello 响应缺少 result")

        val capsSet = hello.caps.toSet()
        val effectiveMode = if (conn.mode == TransportMode.ROOT_STDIO && "offline_fallback" in capsSet) {
            TransportMode.ROOT_STDIO_OFFLINE
        } else {
            conn.mode
        }
        val connected = ConnectionState.Connected(
            mode = effectiveMode,
            daemonVersion = hello.daemonVer,
            protoVersion = hello.protoVer,
            capabilities = capsSet,
        )
        hasEverConnected = true
        _connectionState.value = connected

        if (connected.isOfflineFallback && !isInBackground) {
            scheduleOfflineUpgradeLoop()
        } else {
            offlineUpgradeJob?.cancel()
            offlineUpgradeJob = null
        }

        // 若此前存在事件订阅，重连后自动恢复订阅
        lastEventSubscription?.let { sub ->
            runSuspendCatching {
                sendRawCall(
                    method = "events.subscribe",
                    params = HelmJson.encodeToJsonElement(SubscribeEventsParams.serializer(), sub),
                    timeoutMs = HANDSHAKE_TIMEOUT_MS,
                )
            }
        }
        return connected
    }

    private suspend fun sendRawCall(
        method: String,
        params: JsonElement?,
        timeoutMs: Long,
    ): RpcResponse {
        val conn = activeConnection ?: throw IOException("守护进程尚未连接")
        val reqId = nextId.getAndIncrement()
        val deferred = CompletableDeferred<RpcResponse>()
        pending[reqId] = deferred

        val payload = HelmJson.encodeToString(
            RpcRequest.serializer(),
            RpcRequest(
                v = FrameCodec.PROTO_VERSION,
                id = reqId,
                method = method,
                params = params,
            ),
        )

        try {
            try {
                writeMutex.withLock {
                    withContext(ioDispatcher) {
                        conn.writeFrame(payload)
                    }
                }
            } catch (ioErr: IOException) {
                throw WritePhaseException(conn, ioErr)
            }
            val resp = withTimeout(timeoutMs) { deferred.await() }
            val err = resp.error
            if (err != null) {
                throw HelmRpcException(
                    errorCode = err.errorCode,
                    message = err.message.ifBlank { err.errorCode.userMessage },
                    details = err.details,
                )
            }
            return resp
        } catch (e: TimeoutCancellationException) {
            pending.remove(reqId)
            throw IOException("调用 `$method` 超时（${timeoutMs}ms）", e)
        } catch (e: WritePhaseException) {
            pending.remove(reqId)
            throw e
        } catch (e: Throwable) {
            pending.remove(reqId)
            throw e
        }
    }

    private class WritePhaseException(
        val failedConnection: HelmConnection,
        cause: IOException,
    ) : IOException(cause.message ?: "写帧失败", cause)

    private fun startReaderLoop(conn: HelmConnection) {
        readerJob?.cancel()
        readerJob = scope.launch {
            var failureReason = "守护进程关闭了连接"
            try {
                while (conn.isOpen) {
                    val rawFrame = conn.readFrame() ?: break
                    val msg = try {
                        ServerMessage.decode(rawFrame)
                    } catch (_: Throwable) {
                        // 单帧 JSON 解析异常仅忽略当前坏帧，不炸毁整条长连接与在途请求
                        continue
                    }
                    when (msg) {
                        is ServerMessage.ResponseMsg -> {
                            val resp = msg.response
                            pending.remove(resp.id)?.complete(resp)
                        }
                        is ServerMessage.EventMsg -> {
                            _events.tryEmit(msg.event)
                        }
                    }
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Throwable) {
                failureReason = e.message ?: "读取守护进程数据流异常"
            } finally {
                if (activeConnection === conn) {
                    runCatching { conn.close() }
                    activeConnection = null
                    failAllPending(IOException(failureReason))
                    if (_connectionState.value is ConnectionState.Connected) {
                        _connectionState.value = ConnectionState.Disconnected
                    }
                }
            }
        }
    }

    private fun teardownConnectionLocked(reason: String) {
        val prevConn = activeConnection
        activeConnection = null
        readerJob?.cancel()
        readerJob = null
        runCatching { prevConn?.close() }
        failAllPending(IOException(reason))
    }

    private fun failAllPending(cause: Throwable) {
        val ids = pending.keys.toList()
        for (id in ids) {
            pending.remove(id)?.completeExceptionally(cause)
        }
    }

    companion object {
        const val DEFAULT_RPC_TIMEOUT_MS: Long = 8_000L
        const val HANDSHAKE_TIMEOUT_MS: Long = 5_000L
        const val DELAY_TEST_TIMEOUT_MS: Long = 15_000L
        const val CONFIG_TX_TIMEOUT_MS: Long = 35_000L
        const val PROVIDER_UPDATE_TIMEOUT_MS: Long = 35_000L
        const val DEFAULT_OFFLINE_UPGRADE_INTERVAL_MS: Long = 3_000L
    }
}
