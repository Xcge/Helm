package com.surfing.app.data

import com.surfing.app.core.designsystem.BadgeTone
import com.surfing.app.core.ipc.MihomoDelayHistory
import kotlin.math.max
import kotlin.math.sqrt

/** 基于 Mihomo 历史延迟样本计算出的节点稳定性分级。 */
enum class StabilityLevel(val label: String, val tone: BadgeTone) {
    UNKNOWN("待测", BadgeTone.GRAY),
    TIMEOUT("超时", BadgeTone.RED),
    UNSTABLE("不稳定", BadgeTone.RED),
    FLUCTUATING("波动", BadgeTone.AMBER),
    STABLE("稳定", BadgeTone.GREEN),
    SINGLE_OK("正常", BadgeTone.GREEN),
}

/** 单节点稳定性评估结果（纯数值，便于展示与单元测试）。 */
data class NodeStability(
    val level: StabilityLevel,
    val sampleCount: Int,
    val failRate: Double,
    val cv: Double,
    val spreadMs: Int,
)

/**
 * 节点稳定性纯函数计算器（严格遵循 v8.1 稳定性分级算法）。
 */
object NodeStabilityCalculator {
    private const val MAX_SAMPLES = 10

    fun evaluate(
        history: List<MihomoDelayHistory>,
        overrideDelayMs: Int? = null,
    ): NodeStability {
        val rawSamples = buildList(history.size + 1) {
            for (item in history) {
                add(item.delay)
            }
            if (overrideDelayMs != null) {
                add(if (overrideDelayMs > 0) overrideDelayMs else 0)
            }
        }
        val samples = if (rawSamples.size > MAX_SAMPLES) {
            rawSamples.takeLast(MAX_SAMPLES)
        } else {
            rawSamples
        }

        val n = samples.size
        if (n == 0) {
            return NodeStability(
                level = StabilityLevel.UNKNOWN,
                sampleCount = 0,
                failRate = 0.0,
                cv = 0.0,
                spreadMs = 0,
            )
        }

        val nFail = samples.count { it <= 0 }
        val rFail = nFail.toDouble() / n.toDouble()
        val lastDelay = samples.last()
        val ok = samples.filter { it > 0 }

        var cv = 0.0
        var spreadMs = 0
        if (ok.isNotEmpty()) {
            val mu = ok.sum().toDouble() / ok.size.toDouble()
            var varianceSum = 0.0
            for (d in ok) {
                val diff = d.toDouble() - mu
                varianceSum += diff * diff
            }
            val sigma = sqrt(varianceSum / ok.size.toDouble())
            cv = sigma / max(mu, 1.0)
            spreadMs = (ok.max() - ok.min()).coerceAtLeast(0)
        }

        val level = when {
            lastDelay <= 0 || rFail >= 0.50 -> StabilityLevel.TIMEOUT
            rFail >= 0.20 || (cv >= 0.35 && spreadMs >= 80) || spreadMs >= 250 -> StabilityLevel.UNSTABLE
            rFail > 0.0 || (cv >= 0.15 && spreadMs >= 30) || spreadMs >= 100 -> StabilityLevel.FLUCTUATING
            n >= 2 -> StabilityLevel.STABLE
            else -> StabilityLevel.SINGLE_OK
        }

        return NodeStability(
            level = level,
            sampleCount = n,
            failRate = rFail,
            cv = cv,
            spreadMs = spreadMs,
        )
    }
}
