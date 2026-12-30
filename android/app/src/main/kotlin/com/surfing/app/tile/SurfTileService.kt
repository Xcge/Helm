package com.surfing.app.tile

import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import com.surfing.app.BuildConfig
import com.surfing.app.core.ipc.SurfRpcClient
import com.surfing.app.core.proto.CoreState
import com.surfing.app.core.proto.FirewallPhase
import com.surfing.app.core.proto.GateState
import com.surfing.app.core.proto.StatusSnapshot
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
 * - 支持门控秒级快切（运行中点击 `disarm`/`arm`，已停止时启动核心并挂载规则）；
 * - 锁屏状态下通过 `unlockAndRun` 防止误触，并防连点重入。
 */
class SurfTileService : TileService() {
    private var tileScope: CoroutineScope? = null
    private val toggling = AtomicBoolean(false)

    override fun onStartListening() {
        super.onStartListening()
        tileScope?.cancel()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        tileScope = scope
        scope.launch {
            val status = queryStatusOnce()
            withContext(Dispatchers.Main) {
                applyTilePresentation(status)
            }
        }
    }

    override fun onStopListening() {
        tileScope?.cancel()
        tileScope = null
        super.onStopListening()
    }

    override fun onDestroy() {
        tileScope?.cancel()
        tileScope = null
        super.onDestroy()
    }

    override fun onClick() {
        super.onClick()
        val action = Runnable {
            if (!toggling.compareAndSet(false, true)) return@Runnable
            val scope = tileScope ?: CoroutineScope(SupervisorJob() + Dispatchers.IO).also {
                tileScope = it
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
            val current = client.getStatus()
            val running = current.coreState == CoreState.RUNNING ||
                current.firewallPhase == FirewallPhase.READY
            when {
                !running -> {
                    client.serviceAction("start")
                    client.firewallAction("enable")
                }
                current.gateState == GateState.DISARMED -> {
                    client.firewallAction("arm")
                }
                else -> {
                    client.firewallAction("disarm")
                }
            }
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

    private fun applyTilePresentation(status: StatusSnapshot?) {
        val tile = qsTile ?: return
        val pres = computePresentation(status)
        tile.state = pres.tileState
        tile.subtitle = pres.subtitle
        tile.updateTile()
    }

    private fun newShortLivedClient(): SurfRpcClient = SurfRpcClient(
        clientName = "surfing-qs-tile",
        clientVersion = BuildConfig.VERSION_NAME,
    )

    internal data class TilePresentation(
        val tileState: Int,
        val subtitle: String,
    )

    companion object {
        internal fun computePresentation(status: StatusSnapshot?): TilePresentation {
            if (status == null) {
                return TilePresentation(Tile.STATE_UNAVAILABLE, "未连接 surfd")
            }
            val running = status.coreState == CoreState.RUNNING ||
                status.firewallPhase == FirewallPhase.READY
            return when {
                !running -> TilePresentation(Tile.STATE_INACTIVE, "代理已停止")
                status.gateState == GateState.DISARMED ->
                    TilePresentation(Tile.STATE_INACTIVE, "已暂停（门控直连）")
                status.wifiBypassed ->
                    TilePresentation(Tile.STATE_INACTIVE, "Wi-Fi 旁路直连")
                else ->
                    TilePresentation(Tile.STATE_ACTIVE, "${status.proxyMethod} · 运行中")
            }
        }
    }
}
