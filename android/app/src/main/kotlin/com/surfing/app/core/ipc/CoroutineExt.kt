package com.surfing.app.core.ipc

import kotlinx.coroutines.CancellationException

/**
 * 协程安全版 `runCatching`：始终放行 [CancellationException]，
 * 防止误吞结构化并发取消信号导致悬空 RPC 或异常弹窗。
 */
inline fun <R> runSuspendCatching(block: () -> R): Result<R> = try {
    Result.success(block())
} catch (ce: CancellationException) {
    throw ce
} catch (t: Throwable) {
    Result.failure(t)
}
