package com.helm.app.tile

import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import com.helm.app.BuildConfig
import com.helm.app.core.ipc.HelmRpcClient
import com.helm.app.core.proto.CoreState
import com.helm.app.core.proto.FirewallPhase
import com.helm.app.core.proto.GateState
import com.helm.app.core.proto.StatusSnapshot
import com.helm.app.data.StatusRepository
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.concurrent.atomic.AtomicBoolean

/**
 * 澎湃 OS 4 下拉控制中心快捷磁贴：
 * - 零后台常驻：仅在下拉面板可见或用户点击时创建一次性短连接，操作结束立即 `disconnect()` + `close()`；
 * - 拆分 `listenScope`（面板收起即取消）与 `actionScope`（仅 `onDestroy` 取消），防止收起控制中心腰斩启停事务；
 * - 支持门控秒级快切（运行中点击 `disarm`/`arm`，TUN 无门控链则停服卸载，已停止时启动核心并挂载规则）；
 * - 锁屏状态下通过 `unlockAndRun` 防止误触，并防连点重入。
 */
class HelmTileService : TileService() {
    private var listenScope: CoroutineScope? = null
    private var actionScope: CoroutineScope? = null
    private val toggling = AtomicBoolean(false)

    override fun onStartListening() {
        super.onStartListening()
        listenScope?.cancel()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        listenScope = scope
        scope.launch {
            val status = queryStatusOnce()
            withContext(Dispatchers.Main) {
                applyTilePresentation(status)
            }
        }
    }

    override fun onStopListening() {
        listenScope?.cancel()
        listenScope = null
        super.onStopListening()
    }

    override fun onDestroy() {
        listenScope?.cancel()
        listenScope = null
        actionScope?.cancel()
        actionScope = null
        super.onDestroy()
    }

    override fun onClick() {
        super.onClick()
        val action = Runnable {
            if (!toggling.compareAndSet(false, true)) return@Runnable
            val scope = actionScope ?: CoroutineScope(SupervisorJob() + Dispatchers.IO).also {
                actionScope = it
            }
            qsTile?.let { tile ->
                tile.subtitle = "切换中..."
                tile.updateTile()
            }
            scope.launch {
                try {
                    val nextStatus = toggleOnce()
                    withContext(Dispatchers.Main) {
                        applyTilePresentation(nextStatus)
                    }
                } finally {
                    toggling.set(false)
                }
            }
        }
        if (isLocked) {
            unlockAndRun(action)
        } else {
            action.run()
        }
    }

    private suspend fun queryStatusOnce(): StatusSnapshot? {
        val client = newShortLivedClient()
        return try {
            client.getStatus()
        } catch (ce: CancellationException) {
            throw ce
        } catch (_: Throwable) {
            null
        } finally {
            withContext(NonCancellable) {
                runCatching { client.disconnect() }
                client.close()
            }
        }
    }

    private suspend fun toggleOnce(): StatusSnapshot? {
        val client = newShortLivedClient()
        return try {
            executeToggle(client)
        } finally {
            withContext(NonCancellable) {
                runCatching { client.disconnect() }
                client.close()
            }
        }
    }

    private fun applyTilePresentation(status: StatusSnapshot?) {
        val tile = qsTile ?: return
        val pres = computePresentation(status)
        tile.state = pres.tileState
        tile.subtitle = pres.subtitle
        tile.updateTile()
    }

    private fun newShortLivedClient(): HelmRpcClient = HelmRpcClient(
        clientName = "helm-qs-tile",
        clientVersion = BuildConfig.VERSION_NAME,
    )

    internal data class TilePresentation(
        val tileState: Int,
        val subtitle: String,
    )

    companion object {
        internal suspend fun executeToggle(client: HelmRpcClient): StatusSnapshot? {
            val current = try {
                client.getStatus()
            } catch (ce: CancellationException) {
                throw ce
            } catch (_: Throwable) {
                return null
            }

            val running = current.coreState == CoreState.RUNNING ||
                current.firewallPhase == FirewallPhase.READY

            return try {
                when {
                    !running -> {
                        client.serviceAction("start")
                        client.firewallAction("enable")
                    }
                    current.gateState == GateState.DISARMED -> {
                        client.firewallAction("arm")
                    }
                    current.wifiBypassed -> {
                        client.firewallAction("bypass_disable")
                    }
                    current.gateState == GateState.UNKNOWN -> {
                        // TUN 模式或无门控链：不能调用 disarm，直接卸载规则并停核
                        client.firewallAction("disable")
                        client.serviceAction("stop")
                    }
                    else -> {
                        client.firewallAction("disarm")
                    }
                }
                client.getStatus()
            } catch (ce: CancellationException) {
                throw ce
            } catch (_: Throwable) {
                // 业务异常时优先重查真实状态，避免在 helmd 可达时误报「未连接 helmd」
                try {
                    client.getStatus()
                } catch (ce: CancellationException) {
                    throw ce
                } catch (_: Throwable) {
                    null
                }
            }
        }

        internal fun computePresentation(status: StatusSnapshot?): TilePresentation {
            if (status == null) {
                return TilePresentation(Tile.STATE_UNAVAILABLE, "未连接 helmd")
            }
            val running = status.coreState == CoreState.RUNNING ||
                status.firewallPhase == FirewallPhase.READY
            val methodLabel = StatusRepository.resolveMethodOption(status).label
            return when {
                !running -> TilePresentation(Tile.STATE_INACTIVE, "代理已停止")
                status.gateState == GateState.DISARMED ->
                    TilePresentation(Tile.STATE_INACTIVE, "已暂停（门控直连）")
                status.wifiBypassed ->
                    TilePresentation(Tile.STATE_INACTIVE, "Wi-Fi 旁路直连")
                else ->
                    TilePresentation(Tile.STATE_ACTIVE, "$methodLabel · 运行中")
            }
        }
    }
}
