package com.surfing.app.data

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import com.surfing.app.core.ipc.SurfRpcClient
import com.surfing.app.core.proto.ConfigTarget
import com.surfing.app.core.proto.SetBlockListParams
import com.surfing.app.core.proto.SetProxyFilterParams
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext

/** 已安装应用本地元数据（来自 Android [PackageManager]）。 */
data class InstalledAppMeta(
    val label: String,
    val isSystem: Boolean,
)

/** 解耦 Android `PackageManager`，便于纯 JVM 单测注入。 */
fun interface InstalledAppProvider {
    suspend fun loadMetadata(): Map<String, InstalledAppMeta>
}

class AndroidInstalledAppProvider(
    private val context: Context,
) : InstalledAppProvider {
    override suspend fun loadMetadata(): Map<String, InstalledAppMeta> = withContext(Dispatchers.IO) {
        val pm = context.packageManager
        val apps = runCatching {
            pm.getInstalledApplications(PackageManager.ApplicationInfoFlags.of(0))
        }.getOrDefault(emptyList())

        buildMap(apps.size) {
            for (info in apps) {
                val label = runCatching { pm.getApplicationLabel(info).toString() }
                    .getOrDefault(info.packageName)
                val isSystem = (info.flags and ApplicationInfo.FLAG_SYSTEM) != 0
                put(info.packageName, InstalledAppMeta(label = label, isSystem = isSystem))
            }
        }
    }
}

/** 单条分流 / 断网应用视图项（区分主空间 `0` 与小米双开空间 `999`）。 */
data class AppFilterItem(
    val packageName: String,
    val label: String,
    val appId: Int,
    val userId: Int,
    val effectiveUid: Int,
    val isSystem: Boolean,
    val inProxyList: Boolean,
    val isBlocked: Boolean,
) {
    val userPackageKey: String get() = "$userId:$packageName"
    val isDualSpace: Boolean get() = userId != 0
}

/** 应用分流与断网聚合快照。 */
data class AppFilterSnapshot(
    val proxyMode: String,
    val gidList: List<String>,
    val apps: List<AppFilterItem>,
    val pmPermissionLimited: Boolean = false,
)

/**
 * 应用分流（黑/白名单/Core）与 UID 彻底断网仓库。
 * 并发合并本机 `PackageManager` 名称与 `surfd` `apps.list_uids`（含双开 999），修改后 `apply_now = true` 一步生效。
 */
class AppFilterRepository(
    private val rpcClient: SurfRpcClient,
    private val installedAppProvider: InstalledAppProvider,
) {
    suspend fun loadSnapshot(): AppFilterSnapshot = coroutineScope {
        val uidsDeferred = async { rpcClient.listAppUids() }
        val surfdDeferred = async { rpcClient.getConfig(ConfigTarget.SURFD) }
        val blockDeferred = async {
            rpcClient.getConfig(ConfigTarget.BLOCK_LIST).content
        }
        val metaDeferred = async { installedAppProvider.loadMetadata() }

        val uidEntries = uidsDeferred.await()
        val surfdToml = surfdDeferred.await().content
        val blockRaw = blockDeferred.await()
        val metaMap = metaDeferred.await()

        withContext(Dispatchers.Default) {
            val proxyMode = (SurfdTomlPatcher.readValue(surfdToml, "proxy", "mode") ?: "blacklist")
                .lowercase()
            val userPkgSet = SurfdTomlPatcher.readStringArray(surfdToml, "proxy", "user_packages_list")
                .map { it.trim() }
                .filter { it.isNotEmpty() }
                .toSet()
            val gidList = SurfdTomlPatcher.readStringArray(surfdToml, "proxy", "gid_list")

            val blockLines = blockRaw.lines()
                .map { it.trim() }
                .filter { it.isNotEmpty() && !it.startsWith("#") }
                .toSet()

            val items = uidEntries.map { entry ->
                val meta = metaMap[entry.packageName]
                val userPkgKey = "${entry.userId}:${entry.packageName}"
                val isBlocked = userPkgKey in blockLines || entry.packageName in blockLines
                val displayLabel = meta?.label ?: entry.packageName
                // 三级可信判定（根治 MIUIOP(10022) 截断导致第三方应用误判为系统应用并被隐藏的 Bug）：
                // 1) appId < 10_000 必然为系统应用；
                // 2) PackageManager 返回了元数据 -> 以 FLAG_SYSTEM 为准；
                // 3) 否则采用 surfd 基于 packages.list seinfo + /data/app 返回的 isSystem；
                // 4) 兼容旧版 surfd（isSystem == null）-> 默认视为用户应用（false），宁可展示不隐藏。
                val resolvedIsSystem = when {
                    entry.appId < 10_000 -> true
                    meta != null -> meta.isSystem
                    entry.isSystem != null -> entry.isSystem
                    else -> false
                }
                AppFilterItem(
                    packageName = entry.packageName,
                    label = displayLabel,
                    appId = entry.appId,
                    userId = entry.userId,
                    effectiveUid = entry.effectiveUid,
                    isSystem = resolvedIsSystem,
                    inProxyList = userPkgKey in userPkgSet,
                    isBlocked = isBlocked,
                )
            }.sortedWith(
                compareByDescending<AppFilterItem> { it.inProxyList || it.isBlocked }
                    .thenBy { it.isSystem }
                    .thenBy { it.label.lowercase() }
                    .thenBy { it.userId },
            )

            // 识别澎湃 OS MIUIOP(10022)「读取应用列表」权限被拒绝导致 PackageManager 截断的场景
            val nonSystemPkgs = items.asSequence()
                .filter { !it.isSystem }
                .map { it.packageName }
                .distinct()
                .toList()
            val metaHitCount = nonSystemPkgs.count { it in metaMap }
            val pmPermissionLimited = nonSystemPkgs.size >= 10 &&
                (metaHitCount <= 3 || metaHitCount * 5 < nonSystemPkgs.size)

            AppFilterSnapshot(
                proxyMode = proxyMode,
                gidList = gidList,
                apps = items,
                pmPermissionLimited = pmPermissionLimited,
            )
        }
    }

    suspend fun saveProxyFilter(
        proxyMode: String,
        userPackagesList: List<String>,
        gidList: List<String>,
        applyNow: Boolean = true,
    ) {
        rpcClient.setProxyFilter(
            SetProxyFilterParams(
                proxyMode = proxyMode,
                userPackagesList = userPackagesList.distinct().sorted(),
                gidList = gidList,
                applyNow = applyNow,
            ),
        )
    }

    suspend fun saveBlockList(
        blockedUserPackages: List<String>,
        applyNow: Boolean = true,
    ) {
        rpcClient.setBlockList(
            SetBlockListParams(
                packages = blockedUserPackages.distinct().sorted(),
                applyNow = applyNow,
            ),
        )
    }
}
