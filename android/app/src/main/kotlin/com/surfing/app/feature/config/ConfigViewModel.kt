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
import com.surfing.app.data.SubscriptionSettingsPatcher
import com.surfing.app.data.SurfdTomlPatcher
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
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

/** 「订阅与设置」表单实时校验状态。 */
sealed interface FormCheckStatus {
    data object Idle : FormCheckStatus
    data object Valid : FormCheckStatus
    data class Invalid(val reason: String) : FormCheckStatus
}

/** SAF 导入预检通过后的待确认草稿。 */
data class PendingImportPreview(
    val target: ConfigTarget,
    val fileName: String,
    val content: String,
    val expectedSha256: String?,
)

/** 「订阅与设置」可视化表单状态。 */
data class SubscriptionFormState(
    val isLoading: Boolean = false,
    val isSaving: Boolean = false,
    val loaded: Boolean = false,
    val subBlockFound: Boolean = false,
    val rawSubBlock: String = "",
    val clashSha256: String? = null,
    val rawClashYaml: String = "",
    val surfdSha256: String? = null,
    val rawSurfdToml: String = "",
    // 可编辑表单字段
    val mainSubUrl: String = "",
    val backupSubUrl: String = "",
    val extraSubUrl: String = "",
    val subUpdateViaProxy: Boolean = false,
    val proxyMethod: String = "TPROXY",
    val proxyMode: String = "blacklist",
    val ipv6Enabled: Boolean = true,
    val dnsForwardEnabled: Boolean = true,
    val memLimitMibText: String = "96",
    val gogcText: String = "35",
    // 初始基线（用于判断变更）
    val initialMainSubUrl: String = "",
    val initialBackupSubUrl: String = "",
    val initialExtraSubUrl: String = "",
    val initialSubUpdateViaProxy: Boolean = false,
    val initialProxyMethod: String = "TPROXY",
    val initialProxyMode: String = "blacklist",
    val initialIpv6Enabled: Boolean = true,
    val initialDnsForwardEnabled: Boolean = true,
    val initialMemLimitMibText: String = "96",
    val initialGogcText: String = "35",
    // 校验反馈与合并历史快照
    val checkStatus: FormCheckStatus = FormCheckStatus.Idle,
    val allSnapshots: List<ConfigSnapshotInfo> = emptyList(),
    val pendingImport: PendingImportPreview? = null,
) {
    val subUrlsChanged: Boolean
        get() = subBlockFound && (
            mainSubUrl.trim() != initialMainSubUrl.trim() ||
                backupSubUrl.trim() != initialBackupSubUrl.trim() ||
                extraSubUrl.trim() != initialExtraSubUrl.trim()
            )

    val subUpdateModeChanged: Boolean
        get() = rawClashYaml.isNotBlank() && subUpdateViaProxy != initialSubUpdateViaProxy

    val surfdFieldsChanged: Boolean
        get() = rawSurfdToml.isNotBlank() && (
            proxyMethod != initialProxyMethod ||
                proxyMode != initialProxyMode ||
                ipv6Enabled != initialIpv6Enabled ||
                dnsForwardEnabled != initialDnsForwardEnabled ||
                memLimitMibText.trim() != initialMemLimitMibText.trim() ||
                gogcText.trim() != initialGogcText.trim()
            )
}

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
    val subForm: SubscriptionFormState = SubscriptionFormState(),
)

/**
 * 配置事务、历史快照回滚与「订阅与设置」可视化表单 ViewModel。
 */
class ConfigViewModel(
    private val configRepo: ConfigRepository,
) : ViewModel() {

    private val _uiState = MutableStateFlow(ConfigUiState())
    val uiState: StateFlow<ConfigUiState> = _uiState.asStateFlow()

    private val _messages = Channel<String>(Channel.BUFFERED)
    val messages = _messages.receiveAsFlow()

    private var snapshotsJob: Job? = null
    private var loadFormJob: Job? = null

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

    // ==================== 订阅与设置可视化表单 ====================

    fun loadSubscriptionForm() {
        loadFormJob?.cancel()
        loadFormJob = viewModelScope.launch {
            _uiState.update {
                it.copy(subForm = it.subForm.copy(isLoading = true))
            }
            runSuspendCatching {
                coroutineScope {
                    val subDeferred = async { runSuspendCatching { configRepo.getSubBlock() }.getOrNull() }
                    val clashDeferred = async { runSuspendCatching { configRepo.getConfig(ConfigTarget.CLASH) }.getOrNull() }
                    val surfdDeferred = async { configRepo.getConfig(ConfigTarget.SURFD) }
                    val clashSnapsDeferred = async {
                        runSuspendCatching { configRepo.listSnapshots(ConfigTarget.CLASH) }.getOrDefault(emptyList())
                    }
                    val surfdSnapsDeferred = async {
                        runSuspendCatching { configRepo.listSnapshots(ConfigTarget.SURFD) }.getOrDefault(emptyList())
                    }

                    val sub = subDeferred.await()
                    val clash = clashDeferred.await()
                    val surfd = surfdDeferred.await()
                    val allSnaps = (clashSnapsDeferred.await() + surfdSnapsDeferred.await())
                        .sortedByDescending { it.createdTsMs }
                        .take(8)

                    val subFound = sub?.found == true && !sub.block.isNullOrBlank()
                    val rawSub = sub?.block.orEmpty()
                    val parsedSubs = if (subFound) {
                        SubscriptionSettingsPatcher.parseSubscriptionsFromSubBlock(rawSub)
                    } else {
                        SubscriptionSettingsPatcher.ParsedSubscriptions()
                    }
                    val clashYaml = clash?.content.orEmpty()
                    val viaProxy = if (clashYaml.isNotBlank()) {
                        SubscriptionSettingsPatcher.parseSubUpdateViaProxy(clashYaml)
                    } else {
                        false
                    }

                    val t = surfd.content
                    val method = (SurfdTomlPatcher.readValue(t, "proxy", "method") ?: "TPROXY").uppercase()
                        .let { if (it in setOf("TPROXY", "REDIRECT", "MIXED")) it else "TPROXY" }
                    val mode = (SurfdTomlPatcher.readValue(t, "proxy", "mode") ?: "blacklist").lowercase()
                        .let { if (it in setOf("blacklist", "whitelist", "core")) it else "blacklist" }
                    val ipv6 = SurfdTomlPatcher.readValue(t, "routing", "ipv6") != "false"
                    val dnsForward = SurfdTomlPatcher.readValue(t, "core", "mihomo_dns_forward") != "false"
                    val memLimit = SurfdTomlPatcher.readValue(t, "core", "mihomo_memlimit_mib") ?: "96"
                    val gogc = SurfdTomlPatcher.readValue(t, "core", "mihomo_gogc") ?: "35"

                    SubscriptionFormState(
                        isLoading = false,
                        isSaving = false,
                        loaded = true,
                        subBlockFound = subFound,
                        rawSubBlock = rawSub,
                        clashSha256 = sub?.clashSha256 ?: clash?.sha256,
                        rawClashYaml = clashYaml,
                        surfdSha256 = surfd.sha256,
                        rawSurfdToml = t,
                        mainSubUrl = parsedSubs.mainUrl,
                        backupSubUrl = parsedSubs.backupUrl,
                        extraSubUrl = parsedSubs.extraUrl,
                        subUpdateViaProxy = viaProxy,
                        proxyMethod = method,
                        proxyMode = mode,
                        ipv6Enabled = ipv6,
                        dnsForwardEnabled = dnsForward,
                        memLimitMibText = memLimit,
                        gogcText = gogc,
                        initialMainSubUrl = parsedSubs.mainUrl,
                        initialBackupSubUrl = parsedSubs.backupUrl,
                        initialExtraSubUrl = parsedSubs.extraUrl,
                        initialSubUpdateViaProxy = viaProxy,
                        initialProxyMethod = method,
                        initialProxyMode = mode,
                        initialIpv6Enabled = ipv6,
                        initialDnsForwardEnabled = dnsForward,
                        initialMemLimitMibText = memLimit,
                        initialGogcText = gogc,
                        checkStatus = _uiState.value.subForm.checkStatus,
                        allSnapshots = allSnaps,
                    )
                }
            }.onSuccess { form ->
                _uiState.update { it.copy(subForm = form) }
            }.onFailure { err ->
                _uiState.update {
                    it.copy(
                        subForm = it.subForm.copy(
                            isLoading = false,
                            checkStatus = FormCheckStatus.Invalid(err.message ?: "读取当前配置失败"),
                        ),
                    )
                }
            }
        }
    }

    fun updateSubscriptionForm(transform: (SubscriptionFormState) -> SubscriptionFormState) {
        _uiState.update { st ->
            st.copy(subForm = transform(st.subForm).copy(checkStatus = FormCheckStatus.Idle))
        }
    }

    fun clearSubscriptionFormCheck() {
        _uiState.update { st ->
            st.copy(subForm = st.subForm.copy(checkStatus = FormCheckStatus.Idle))
        }
    }

    /** 校验表单 → 串行 dryRun 事务预检 → 正式原子提交并刷新基线与快照。 */
    fun saveSubscriptionForm(onCommitted: () -> Unit = {}) {
        val form = _uiState.value.subForm
        if (form.isSaving || form.isLoading) return
        if (!form.loaded) {
            _uiState.update {
                it.copy(subForm = form.copy(checkStatus = FormCheckStatus.Invalid("配置尚未加载完成")))
            }
            return
        }

        val validationError = validateFormInputs(form)
        if (validationError != null) {
            _uiState.update {
                it.copy(subForm = form.copy(checkStatus = FormCheckStatus.Invalid(validationError)))
            }
            return
        }

        val needSubUrls = form.subUrlsChanged
        val needSubMode = form.subUpdateModeChanged
        val needSurfd = form.surfdFieldsChanged
        if (!needSubUrls && !needSubMode && !needSurfd) {
            _uiState.update { it.copy(subForm = form.copy(checkStatus = FormCheckStatus.Valid)) }
            _messages.trySend("配置有效，无变更项")
            return
        }

        val patchedSubBlock = if (needSubUrls) {
            SubscriptionSettingsPatcher.patchSubscriptionsInSubBlock(
                subBlock = form.rawSubBlock,
                mainUrl = form.mainSubUrl,
                backupUrl = form.backupSubUrl,
                extraUrl = form.extraSubUrl,
            )
        } else {
            null
        }
        val patchedSurfd = if (needSurfd) {
            val memVal = form.memLimitMibText.trim().toInt()
            val gogcVal = form.gogcText.trim().toInt()
            SurfdTomlPatcher.patchValues(
                form.rawSurfdToml,
                listOf(
                    Triple("proxy", "method", SurfdTomlPatcher.formatString(form.proxyMethod)),
                    Triple("proxy", "mode", SurfdTomlPatcher.formatString(form.proxyMode)),
                    Triple("routing", "ipv6", form.ipv6Enabled.toString()),
                    Triple("core", "mihomo_dns_forward", form.dnsForwardEnabled.toString()),
                    Triple("core", "mihomo_memlimit_mib", memVal.toString()),
                    Triple("core", "mihomo_gogc", gogcVal.toString()),
                ),
            )
        } else {
            null
        }

        viewModelScope.launch {
            _uiState.update {
                it.copy(subForm = it.subForm.copy(isSaving = true, checkStatus = FormCheckStatus.Idle))
            }
            val result = runSuspendCatching {
                // 1) 全量预检（dryRun = true），任一失败直接拦截，原配置零修改
                if (patchedSubBlock != null) {
                    configRepo.setSubBlock(
                        block = patchedSubBlock,
                        dryRun = true,
                        expectedSha256 = form.clashSha256,
                        reason = "更新订阅链接",
                    )
                }
                if (needSubMode) {
                    val baseClash = if (patchedSubBlock != null) {
                        form.rawClashYaml
                    } else {
                        form.rawClashYaml
                    }
                    val patchedClash = SubscriptionSettingsPatcher.patchSubUpdateViaProxy(
                        baseClash,
                        form.subUpdateViaProxy,
                    )
                    configRepo.applyConfig(
                        target = ConfigTarget.CLASH,
                        content = patchedClash,
                        dryRun = true,
                        expectedSha256 = form.clashSha256,
                        reason = "更新订阅更新方式",
                    )
                }
                if (patchedSurfd != null) {
                    configRepo.applyConfig(
                        target = ConfigTarget.SURFD,
                        content = patchedSurfd,
                        dryRun = true,
                        expectedSha256 = form.surfdSha256,
                        reason = "更新基础网络与性能设置",
                    )
                }

                // 2) 全部预检通过，执行正式提交（dryRun = false）
                if (patchedSubBlock != null) {
                    configRepo.setSubBlock(
                        block = patchedSubBlock,
                        dryRun = false,
                        expectedSha256 = form.clashSha256,
                        reason = "更新订阅链接",
                    )
                }
                if (needSubMode) {
                    val latestClash = if (patchedSubBlock != null) {
                        configRepo.getConfig(ConfigTarget.CLASH)
                    } else {
                        null
                    }
                    val clashText = latestClash?.content ?: form.rawClashYaml
                    val clashSha = latestClash?.sha256 ?: form.clashSha256
                    val patchedClash = SubscriptionSettingsPatcher.patchSubUpdateViaProxy(
                        clashText,
                        form.subUpdateViaProxy,
                    )
                    configRepo.applyConfig(
                        target = ConfigTarget.CLASH,
                        content = patchedClash,
                        dryRun = false,
                        expectedSha256 = clashSha,
                        reason = "更新订阅更新方式",
                    )
                }
                if (patchedSurfd != null) {
                    configRepo.applyConfig(
                        target = ConfigTarget.SURFD,
                        content = patchedSurfd,
                        dryRun = false,
                        expectedSha256 = form.surfdSha256,
                        reason = "更新基础网络与性能设置",
                    )
                }
            }

            result.onSuccess {
                _uiState.update {
                    it.copy(
                        subForm = it.subForm.copy(
                            isSaving = false,
                            checkStatus = FormCheckStatus.Valid,
                        ),
                    )
                }
                _messages.trySend("配置有效并已保存")
                loadSubscriptionForm()
                onCommitted()
            }.onFailure { err ->
                _uiState.update {
                    it.copy(
                        subForm = it.subForm.copy(
                            isSaving = false,
                            checkStatus = FormCheckStatus.Invalid(err.message ?: "配置校验失败"),
                        ),
                    )
                }
            }
        }
    }

    /** 「订阅与设置」SAF 导入配置：先走事务预检，失败直接拦截并显示错误原因，通过则弹确认。 */
    fun validateImportedFileForSettings(target: ConfigTarget, fileName: String, rawContent: String) {
        val cleaned = rawContent.removePrefix("\uFEFF")
        if (cleaned.isBlank()) {
            _uiState.update {
                it.copy(subForm = it.subForm.copy(checkStatus = FormCheckStatus.Invalid("导入的文件内容为空")))
            }
            return
        }
        viewModelScope.launch {
            _uiState.update {
                it.copy(subForm = it.subForm.copy(isSaving = true, checkStatus = FormCheckStatus.Idle))
            }
            runSuspendCatching {
                val currentSha = runSuspendCatching { configRepo.getConfig(target).sha256 }.getOrNull()
                configRepo.applyConfig(
                    target = target,
                    content = cleaned,
                    dryRun = true,
                    expectedSha256 = currentSha,
                    reason = "导入预检：$fileName",
                )
                PendingImportPreview(
                    target = target,
                    fileName = fileName,
                    content = cleaned,
                    expectedSha256 = currentSha,
                )
            }.onSuccess { preview ->
                _uiState.update {
                    it.copy(
                        subForm = it.subForm.copy(
                            isSaving = false,
                            checkStatus = FormCheckStatus.Valid,
                            pendingImport = preview,
                        ),
                    )
                }
            }.onFailure { err ->
                _uiState.update {
                    it.copy(
                        subForm = it.subForm.copy(
                            isSaving = false,
                            checkStatus = FormCheckStatus.Invalid("导入校验失败：${err.message ?: "格式有误"}"),
                        ),
                    )
                }
            }
        }
    }

    fun dismissPendingImport() {
        _uiState.update { it.copy(subForm = it.subForm.copy(pendingImport = null)) }
    }

    fun confirmPendingImport(onCommitted: () -> Unit = {}) {
        val preview = _uiState.value.subForm.pendingImport ?: return
        _uiState.update {
            it.copy(subForm = it.subForm.copy(pendingImport = null, isSaving = true))
        }
        viewModelScope.launch {
            runSuspendCatching {
                configRepo.applyConfig(
                    target = preview.target,
                    content = preview.content,
                    dryRun = false,
                    expectedSha256 = preview.expectedSha256,
                    reason = "导入配置：${preview.fileName}",
                )
            }.onSuccess {
                _uiState.update {
                    it.copy(
                        subForm = it.subForm.copy(
                            isSaving = false,
                            checkStatus = FormCheckStatus.Valid,
                        ),
                    )
                }
                _messages.trySend("已导入并应用 ${preview.fileName}")
                loadSubscriptionForm()
                onCommitted()
            }.onFailure { err ->
                _uiState.update {
                    it.copy(
                        subForm = it.subForm.copy(
                            isSaving = false,
                            checkStatus = FormCheckStatus.Invalid(err.message ?: "导入提交失败"),
                        ),
                    )
                }
            }
        }
    }

    /** 构造导出配置内容（支持完整含订阅 vs 脱敏不含订阅）。 */
    suspend fun buildExportContent(includeSubscriptions: Boolean): Result<Pair<String, String>> {
        return runSuspendCatching {
            val clash = configRepo.getConfig(ConfigTarget.CLASH)
            val content = if (includeSubscriptions) {
                clash.content
            } else {
                SubscriptionSettingsPatcher.redactClashSubscriptions(clash.content)
            }
            val fileName = if (includeSubscriptions) {
                "surfing-config.yaml"
            } else {
                "surfing-config-redacted.yaml"
            }
            fileName to content
        }
    }

    private fun validateFormInputs(form: SubscriptionFormState): String? {
        if (form.subUrlsChanged) {
            val main = form.mainSubUrl.trim()
            if (main.isEmpty()) {
                return "主订阅链接不能为空"
            }
            val allNonEmpty = listOf(main, form.backupSubUrl.trim(), form.extraSubUrl.trim())
                .filter { it.isNotEmpty() }
            for (url in allNonEmpty) {
                if (!url.startsWith("http://", ignoreCase = true) &&
                    !url.startsWith("https://", ignoreCase = true)
                ) {
                    return "订阅链接须以 http:// 或 https:// 开头"
                }
            }
        }
        val mem = form.memLimitMibText.trim().toIntOrNull()
            ?: return "内存上限请输入整数（32~4096，0 为不限）"
        if (mem != 0 && mem !in 32..4096) {
            return "内存上限需在 32~4096 MB 之间（或填 0 不限）"
        }
        val gogc = form.gogcText.trim().toIntOrNull()
            ?: return "GC 频率请输入整数（10~1000，0 为不限）"
        if (gogc != 0 && gogc !in 10..1000) {
            return "GC 频率需在 10~1000 之间（或填 0 不限）"
        }
        return null
    }

    // ==================== 源文件编辑器与快照回滚 ====================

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
                        _messages.trySend("未在 config.yaml 中找到订阅区块，请使用全文编辑")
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
                    if (_uiState.value.subForm.loaded) {
                        loadSubscriptionForm()
                    }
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

    fun confirmRollback(onCommitted: () -> Unit = {}) {
        val snap = _uiState.value.pendingRollbackSnapshot ?: return
        _uiState.update { it.copy(pendingRollbackSnapshot = null, isBusy = true) }
        viewModelScope.launch {
            runCatching { configRepo.rollback(snap.target, snap.snapshotId) }
                .onSuccess { res ->
                    _uiState.update { it.copy(isBusy = false) }
                    _messages.trySend("已回滚至快照 ${res.restoredSnapshotId}")
                    refreshSnapshots(snap.target)
                    if (_uiState.value.subForm.loaded) {
                        loadSubscriptionForm()
                    }
                    if (snap.target == ConfigTarget.SURFD) {
                        refreshIpcWhitelist()
                    }
                    onCommitted()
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
                    _messages.trySend(err.message ?: "读取授权状态失败")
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
                        "已绑定应用签名，免 Root 直连已生效"
                    } else {
                        "已写入应用白名单"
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
                                title = "写入授权白名单失败",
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
