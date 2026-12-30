package com.surfing.app.feature.config

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.surfing.app.core.ipc.SurfRpcException
import com.surfing.app.core.ipc.runSuspendCatching
import com.surfing.app.core.proto.ConfigSnapshotInfo
import com.surfing.app.core.proto.ConfigTarget
import com.surfing.app.core.proto.ConfigTxStatus
import com.surfing.app.data.ConfigRepository
import com.surfing.app.data.IpcWhitelistStatus
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.receiveAsFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

/** 供配置事务编辑器使用的编辑模式（全文编辑 vs 订阅区块可视化编辑）。 */
enum class EditorMode {
    NONE,
    FULL_CONFIG,
    SUBSCRIPTION_BLOCK,
}

data class ConfigValidationAlert(
    val title: String,
    val code: String,
    val detail: String,
)

data class ConfigUiState(
    val selectedTarget: ConfigTarget = ConfigTarget.CLASH,
    val snapshots: List<ConfigSnapshotInfo> = emptyList(),
    val currentSha256: String? = null,
    val editorMode: EditorMode = EditorMode.NONE,
    val draftContent: String = "",
    val draftReason: String = "",
    val pendingRollbackSnapshot: ConfigSnapshotInfo? = null,
    val validationAlert: ConfigValidationAlert? = null,
    val isBusy: Boolean = false,
    val ipcWhitelist: IpcWhitelistStatus? = null,
    val isWhitelistBusy: Boolean = false,
)

/**
 * 配置事务与 5 份历史快照回滚 ViewModel：
 * 负责四大核心目标（`surfd.toml` / `config.yaml` / `block.list` / `hosts`）的原子预检、提交、
 * 订阅区块无损编辑以及快照一键回滚。
 */
class ConfigViewModel(
    private val configRepo: ConfigRepository,
) : ViewModel() {

    private val _uiState = MutableStateFlow(ConfigUiState())
    val uiState: StateFlow<ConfigUiState> = _uiState.asStateFlow()

    private val _messages = Channel<String>(Channel.BUFFERED)
    val messages = _messages.receiveAsFlow()

    private var snapshotsJob: Job? = null

    fun selectTarget(target: ConfigTarget) {
        _uiState.update { it.copy(selectedTarget = target) }
        refreshSnapshots(target)
    }

    fun refreshSnapshots(target: ConfigTarget = _uiState.value.selectedTarget) {
        snapshotsJob?.cancel()
        snapshotsJob = viewModelScope.launch {
            runSuspendCatching { configRepo.listSnapshots(target) }
                .onSuccess { list ->
                    if (_uiState.value.selectedTarget == target) {
                        _uiState.update { it.copy(snapshots = list) }
                    }
                }
                .onFailure { err ->
                    _messages.trySend(err.message ?: "读取配置快照列表失败")
                }
        }
    }

    fun openFullEditor(target: ConfigTarget = _uiState.value.selectedTarget) {
        viewModelScope.launch {
            _uiState.update { it.copy(isBusy = true, selectedTarget = target) }
            runSuspendCatching { configRepo.getConfig(target) }
                .onSuccess { cfg ->
                    _uiState.update {
                        it.copy(
                            editorMode = EditorMode.FULL_CONFIG,
                            draftContent = cfg.content,
                            currentSha256 = cfg.sha256,
                            draftReason = "",
                            isBusy = false,
                        )
                    }
                }
                .onFailure { err ->
                    _uiState.update { it.copy(isBusy = false) }
                    _messages.trySend(err.message ?: "读取配置文件失败")
                }
        }
    }

    /** 将系统文件选择器读取的本地配置文本载入原子事务编辑器（自动去 UTF-8 BOM 并附带导入备注）。 */
    fun openImportedDraft(target: ConfigTarget, fileName: String, rawContent: String) {
        val cleaned = rawContent.removePrefix("\uFEFF")
        if (cleaned.isBlank()) {
            _messages.trySend("导入的文件内容为空，已取消")
            return
        }
        viewModelScope.launch {
            _uiState.update { it.copy(isBusy = true, selectedTarget = target) }
            val currentSha = runCatching { configRepo.getConfig(target).sha256 }.getOrNull()
            _uiState.update {
                it.copy(
                    editorMode = EditorMode.FULL_CONFIG,
                    draftContent = cleaned,
                    currentSha256 = currentSha,
                    draftReason = "导入文件：$fileName",
                    isBusy = false,
                )
            }
            _messages.trySend("已载入 $fileName，请点击「仅预检」或「保存并生效」")
        }
    }

    fun openSubBlockEditor() {
        viewModelScope.launch {
            _uiState.update { it.copy(isBusy = true, selectedTarget = ConfigTarget.CLASH) }
            runCatching { configRepo.getSubBlock() }
                .onSuccess { sub ->
                    if (!sub.found || sub.block == null) {
                        _uiState.update { it.copy(isBusy = false) }
                        _messages.trySend("未在 config.yaml 中找到 `# 订阅地址相关 .. profile: ↑` 区块，请使用全文编辑")
                    } else {
                        _uiState.update {
                            it.copy(
                                editorMode = EditorMode.SUBSCRIPTION_BLOCK,
                                draftContent = sub.block,
                                currentSha256 = sub.clashSha256,
                                draftReason = "更新订阅链接",
                                isBusy = false,
                            )
                        }
                    }
                }
                .onFailure { err ->
                    _uiState.update { it.copy(isBusy = false) }
                    _messages.trySend(err.message ?: "提取订阅区块失败")
                }
        }
    }

    fun updateDraftContent(text: String) {
        _uiState.update { it.copy(draftContent = text) }
    }

    fun updateDraftReason(reason: String) {
        _uiState.update { it.copy(draftReason = reason) }
    }

    fun closeEditor() {
        _uiState.update { it.copy(editorMode = EditorMode.NONE) }
    }

    fun dismissValidationAlert() {
        _uiState.update { it.copy(validationAlert = null) }
    }

    fun submitEditor(dryRun: Boolean) {
        val st = _uiState.value
        if (st.isBusy || st.editorMode == EditorMode.NONE) return

        viewModelScope.launch {
            _uiState.update { it.copy(isBusy = true) }
            val result = runCatching {
                when (st.editorMode) {
                    EditorMode.SUBSCRIPTION_BLOCK -> configRepo.setSubBlock(
                        block = st.draftContent,
                        dryRun = dryRun,
                        expectedSha256 = st.currentSha256,
                        reason = st.draftReason.trim().ifEmpty { "更新订阅区块" },
                    )
                    EditorMode.FULL_CONFIG -> configRepo.applyConfig(
                        target = st.selectedTarget,
                        content = st.draftContent,
                        dryRun = dryRun,
                        expectedSha256 = st.currentSha256,
                        reason = st.draftReason.trim().ifEmpty { "手动编辑配置" },
                    )
                    EditorMode.NONE -> return@launch
                }
            }

            result.onSuccess { res ->
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        editorMode = if (dryRun) it.editorMode else EditorMode.NONE,
                    )
                }
                val warnNote = if (res.warnings.isNotEmpty()) "（${res.warnings.size} 条警告）" else ""
                val msg = when (res.status) {
                    ConfigTxStatus.VALIDATED -> "预检通过，语法与端口校验无误$warnNote"
                    ConfigTxStatus.COMMITTED -> "配置已原子生效并留存历史快照$warnNote"
                    ConfigTxStatus.ROLLED_BACK -> "热重载未通过，已自动回滚至上一版本"
                }
                _messages.trySend(msg)
                if (!dryRun) {
                    refreshSnapshots(st.selectedTarget)
                }
            }.onFailure { err ->
                val code = (err as? SurfRpcException)?.errorCode?.wireName ?: "E_CONFIG_ERROR"
                val title = if (code == "E_CONFIG_ROLLED_BACK") {
                    "热重载失败 · 已自动回滚"
                } else {
                    "配置预检失败 · 已自动拦截"
                }
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        validationAlert = ConfigValidationAlert(
                            title = title,
                            code = code,
                            detail = err.message ?: "未知校验错误",
                        ),
                    )
                }
            }
        }
    }

    fun requestRollback(snapshot: ConfigSnapshotInfo) {
        _uiState.update { it.copy(pendingRollbackSnapshot = snapshot) }
    }

    fun dismissRollbackDialog() {
        _uiState.update { it.copy(pendingRollbackSnapshot = null) }
    }

    fun confirmRollback() {
        val snap = _uiState.value.pendingRollbackSnapshot ?: return
        _uiState.update { it.copy(pendingRollbackSnapshot = null, isBusy = true) }
        viewModelScope.launch {
            runCatching { configRepo.rollback(snap.target, snap.snapshotId) }
                .onSuccess { res ->
                    _uiState.update { it.copy(isBusy = false) }
                    _messages.trySend("已原子回滚至快照 ${res.restoredSnapshotId}")
                    refreshSnapshots(snap.target)
                    if (snap.target == ConfigTarget.SURFD) {
                        refreshIpcWhitelist()
                    }
                }
                .onFailure { err ->
                    _uiState.update { it.copy(isBusy = false) }
                    _messages.trySend(err.message ?: "回滚失败")
                }
        }
    }

    fun refreshIpcWhitelist() {
        if (_uiState.value.isWhitelistBusy) return
        viewModelScope.launch {
            _uiState.update { it.copy(isWhitelistBusy = true) }
            runCatching { configRepo.loadIpcWhitelistStatus() }
                .onSuccess { status ->
                    _uiState.update { it.copy(ipcWhitelist = status, isWhitelistBusy = false) }
                }
                .onFailure { err ->
                    _uiState.update { it.copy(isWhitelistBusy = false) }
                    _messages.trySend(err.message ?: "读取 IPC 安全白名单状态失败")
                }
        }
    }

    fun enrollIpcWhitelist() {
        if (_uiState.value.isWhitelistBusy || _uiState.value.isBusy) return
        viewModelScope.launch {
            _uiState.update { it.copy(isWhitelistBusy = true) }
            runCatching { configRepo.enrollCurrentAppToIpcWhitelist(bindCert = true) }
                .onSuccess { updated ->
                    _uiState.update { it.copy(ipcWhitelist = updated, isWhitelistBusy = false) }
                    val msg = if (updated.isFullyPinned) {
                        "已原子绑定包名与证书 SHA-256 并热生效，下次 UDS 连接将自动免 Root 直连"
                    } else {
                        "已将包名写入 IPC 白名单（未检测到有效证书指纹）"
                    }
                    _messages.trySend(msg)
                    if (_uiState.value.selectedTarget == ConfigTarget.SURFD) {
                        refreshSnapshots(ConfigTarget.SURFD)
                    }
                }
                .onFailure { err ->
                    val code = (err as? SurfRpcException)?.errorCode?.wireName ?: "E_CONFIG_ERROR"
                    _uiState.update {
                        it.copy(
                            isWhitelistBusy = false,
                            validationAlert = ConfigValidationAlert(
                                title = "写入 IPC 白名单失败",
                                code = code,
                                detail = err.message ?: "未知错误",
                            ),
                        )
                    }
                }
        }
    }

    fun postMessage(message: String) {
        _messages.trySend(message)
    }
}
