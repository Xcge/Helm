package com.helm.app.feature.overview

import androidx.compose.animation.animateColorAsState
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.helm.app.core.designsystem.DelayBadge
import com.helm.app.core.designsystem.HyperCard
import com.helm.app.core.designsystem.HyperCardShape
import com.helm.app.core.designsystem.HyperMotionTokens
import com.helm.app.core.designsystem.HyperOsTokens
import com.helm.app.core.designsystem.HyperSectionHeader
import com.helm.app.core.designsystem.HyperSegmentedControl
import com.helm.app.core.designsystem.HyperSwitchRow
import com.helm.app.core.designsystem.LocalMotionReduced
import com.helm.app.core.designsystem.OfflineFallbackBanner
import com.helm.app.core.proto.formatUptime
import com.helm.app.data.ConnectivityProbeItem
import com.helm.app.data.ProxyMethodOption
import java.util.Locale

@Composable
fun OverviewScreen(
    state: OverviewUiState,
    onToggleMaster: (Boolean) -> Unit,
    onToggleGate: () -> Unit,
    onRestartCore: () -> Unit,
    onNavigateNodes: () -> Unit,
    onTestPrimaryDelay: () -> Unit,
    onStartConnectivityPolling: () -> Unit,
    onStopConnectivityPolling: () -> Unit,
    onRefreshConnectivityNow: () -> Unit,
    onSelectMethod: (ProxyMethodOption) -> Unit,
    onSelectClashMode: (String) -> Unit,
    onToggleIpv6: (Boolean) -> Unit,
    onToggleWifiBypass: (Boolean) -> Unit,
    onRefresh: () -> Unit,
) {
    val busy = state.busyLabel != null
    val lifecycleOwner = LocalLifecycleOwner.current

    // 严格绑定总览页前台生命周期：进入/回前台立即测一次并 15s 自动刷新，切 Tab 或退后台立刻停止
    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            when (event) {
                Lifecycle.Event.ON_RESUME -> {
                    onStartConnectivityPolling()
                }
                Lifecycle.Event.ON_PAUSE -> {
                    onStopConnectivityPolling()
                }
                else -> Unit
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose {
            lifecycleOwner.lifecycle.removeObserver(observer)
            onStopConnectivityPolling()
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 18.dp, vertical = 6.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        if (state.isOfflineFallback) {
            OfflineFallbackBanner(onClick = onRefresh)
        }

        state.errorMessage?.let { msg ->
            HyperCard(
                containerColor = HyperOsTokens.Danger.copy(alpha = 0.10f),
                contentPaddingDp = 14,
                onClick = onRefresh,
            ) {
                Text(
                    text = "通信提示（点此重试）",
                    style = MaterialTheme.typography.labelLarge,
                    color = HyperOsTokens.Danger,
                    fontWeight = FontWeight.Bold,
                )
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    text = msg,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurface,
                )
            }
        }

        // 1. Hero 渐变主开关卡片
        HeroStatusCard(
            state = state,
            busy = busy,
            onToggleMaster = onToggleMaster,
            onToggleGate = onToggleGate,
            onRestartCore = onRestartCore,
        )

        // 2. 当前出口卡片（含节点延迟 + Huawei / Google / Cloudflare 前台动态连通性）
        HyperSectionHeader(
            title = "当前出口",
            actionLabel = "切换节点 →",
            onActionClick = onNavigateNodes,
        )
        HyperCard(onClick = onNavigateNodes) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Column(modifier = Modifier.weight(1f).padding(end = 10.dp)) {
                    Text(
                        text = state.primaryNodeName ?: if (state.isRunning) "未读取到节点信息" else "核心未运行",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Spacer(modifier = Modifier.height(3.dp))
                    val groupText = state.primaryGroupName?.let { "策略组：$it" } ?: "点击进入节点页查看"
                    val protoText = state.primaryNodeProtocol?.let { " · $it" }.orEmpty()
                    Text(
                        text = groupText + protoText,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                val canTestPrimary = state.isRunning &&
                    !state.primaryNodeName.isNullOrBlank() &&
                    !state.primaryNodeProtocol.equals("Direct", ignoreCase = true)
                DelayBadge(
                    delayMs = state.primaryNodeDelayMs,
                    testing = state.isTestingPrimaryDelay,
                    onClick = if (canTestPrimary) onTestPrimaryDelay else null,
                )
            }

            HorizontalDivider(
                modifier = Modifier.padding(vertical = 10.dp),
                color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.06f),
            )

            ConnectivityProbesRow(
                probes = state.connectivityProbes,
                onRefreshClick = onRefreshConnectivityNow,
            )
        }

        // 3. 代理方式
        val isMeowCore = state.status?.coreEngine.equals("meow", ignoreCase = true)
        val disabledMethods = if (isMeowCore) {
            setOf(ProxyMethodOption.MIXED, ProxyMethodOption.TUN)
        } else {
            emptySet()
        }
        HyperSectionHeader(title = "代理方式")
        HyperCard(contentPaddingDp = 12) {
            HyperSegmentedControl(
                options = ProxyMethodOption.entries.map { it to it.label },
                selected = state.activeMethod,
                onSelect = onSelectMethod,
                enabled = !busy && state.status != null,
                disabledValues = disabledMethods,
                onDisabledClick = { onSelectMethod(it) },
            )
        }

        // 4. 分流模式
        HyperSectionHeader(title = "分流模式")
        HyperCard(contentPaddingDp = 12) {
            HyperSegmentedControl(
                options = listOf(
                    "rule" to "规则分流",
                    "global" to "全局代理",
                    "direct" to "全局直连",
                ),
                selected = state.clashMode,
                onSelect = onSelectClashMode,
                enabled = !busy && state.isRunning,
            )
        }

        // 5. 运行状态双列指标卡
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            val rssText = state.status?.coreRssKb?.let { kb ->
                String.format(Locale.US, "%.1f MB", kb / 1024.0)
            } ?: "--"
            val pidSub = state.status?.corePid?.let { pid ->
                state.coreVersion?.let { v -> "${state.coreEngineLabel} · $v" } ?: "PID $pid"
            } ?: "核心未启动"
            MetricCard(
                modifier = Modifier.weight(1f),
                label = "内存占用",
                value = rssText,
                sub = pidSub,
            )

            val ipv6Val = if (state.status?.ipv6Enabled == true) "IPv6 开启" else "仅 IPv4"
            val wifiSub = when {
                state.wifi?.connected == true -> "Wi-Fi：${state.wifi.ssid ?: "已连接"}"
                state.wifi != null -> "蜂窝网络"
                else -> "待刷新"
            }
            MetricCard(
                modifier = Modifier.weight(1f),
                label = "双栈网络",
                value = ipv6Val,
                sub = wifiSub,
            )
        }

        // 6. 快捷网络策略开关
        HyperCard {
            HyperSwitchRow(
                title = "IPv6 代理",
                checked = state.status?.ipv6Enabled == true,
                onCheckedChange = onToggleIpv6,
                enabled = !busy && state.status != null,
            )
            HorizontalDivider(
                modifier = Modifier.padding(vertical = 4.dp),
                color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.06f),
            )
            HyperSwitchRow(
                title = "Wi-Fi 旁路",
                subtitle = if (state.status?.wifiBypassed == true) "当前已直连旁路" else null,
                checked = state.wifiControlEnabled,
                onCheckedChange = onToggleWifiBypass,
                enabled = !busy && state.status != null,
            )
        }

        Spacer(modifier = Modifier.navigationBarsPadding().height(104.dp))
    }
}

@Composable
private fun HeroStatusCard(
    state: OverviewUiState,
    busy: Boolean,
    onToggleMaster: (Boolean) -> Unit,
    onToggleGate: () -> Unit,
    onRestartCore: () -> Unit,
) {
    val isRunning = state.isRunning
    val gateSupported = state.activeMethod != ProxyMethodOption.TUN &&
        state.status?.gateState != com.helm.app.core.proto.GateState.UNKNOWN
    val isPaused = isRunning && gateSupported && !state.isGateArmed
    val reduced = LocalMotionReduced.current

    val startColor by animateColorAsState(
        targetValue = when {
            !isRunning -> MaterialTheme.colorScheme.surface
            isPaused -> Color(0xFFD97706)
            else -> Color(0xFF0D84FF)
        },
        animationSpec = HyperMotionTokens.colorFast(reduced),
        label = "hero_grad_start",
    )
    val endColor by animateColorAsState(
        targetValue = when {
            !isRunning -> MaterialTheme.colorScheme.surface
            isPaused -> Color(0xFFB45309)
            else -> Color(0xFF2563EB)
        },
        animationSpec = HyperMotionTokens.colorFast(reduced),
        label = "hero_grad_end",
    )
    val bgBrush = Brush.linearGradient(listOf(startColor, endColor))
    val contentColor = if (isRunning) Color.White else MaterialTheme.colorScheme.onSurface
    val subColor = if (isRunning) Color.White.copy(alpha = 0.85f) else MaterialTheme.colorScheme.onSurfaceVariant
    val dotColor by animateColorAsState(
        targetValue = when {
            !isRunning -> MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.45f)
            isPaused -> Color(0xFFFDE68A)
            else -> Color(0xFF4ADE80)
        },
        animationSpec = HyperMotionTokens.colorFast(reduced),
        label = "hero_dot_color",
    )

    val titleText = state.busyLabel ?: when {
        !isRunning -> "代理已停止"
        isPaused -> "已暂停"
        else -> "运行中"
    }
    val metaText = when {
        state.status == null -> "正在连接服务..."
        !isRunning -> "已停止 · 直连上网"
        isPaused -> "${state.activeMethod.label} · 直连放行中"
        else -> "${state.activeMethod.label} · 已运行 ${formatUptime(state.status.uptimeSecs)}"
    }

    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = HyperCardShape,
        color = Color.Transparent,
        shadowElevation = if (isRunning) 4.dp else 1.dp,
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .background(bgBrush)
                .padding(18.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Column(modifier = Modifier.weight(1f).padding(end = 12.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Box(
                            modifier = Modifier
                                .size(9.dp)
                                .clip(CircleShape)
                                .background(dotColor),
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(
                            text = titleText,
                            fontSize = 18.sp,
                            fontWeight = FontWeight.Bold,
                            color = contentColor,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f, fill = false),
                        )
                        if (state.status != null) {
                            Spacer(modifier = Modifier.width(8.dp))
                            Box(
                                modifier = Modifier
                                    .clip(RoundedCornerShape(999.dp))
                                    .background(
                                        if (isRunning) {
                                            Color.White.copy(alpha = 0.22f)
                                        } else {
                                            MaterialTheme.colorScheme.surfaceVariant
                                        },
                                    )
                                    .padding(horizontal = 8.dp, vertical = 2.dp),
                            ) {
                                Text(
                                    text = state.coreEngineLabel,
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    color = if (isRunning) {
                                        Color.White
                                    } else {
                                        MaterialTheme.colorScheme.onSurfaceVariant
                                    },
                                    maxLines = 1,
                                )
                            }
                        }
                    }
                    Spacer(modifier = Modifier.height(6.dp))
                    Text(
                        text = metaText,
                        fontSize = 12.sp,
                        color = subColor,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                    )
                }

                Switch(
                    checked = isRunning,
                    onCheckedChange = onToggleMaster,
                    enabled = !busy,
                    colors = SwitchDefaults.colors(
                        checkedThumbColor = Color.White,
                        checkedTrackColor = Color.White.copy(alpha = 0.30f),
                        uncheckedThumbColor = Color.White,
                        uncheckedTrackColor = MaterialTheme.colorScheme.surfaceVariant,
                    ),
                )
            }

            Spacer(modifier = Modifier.height(16.dp))

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                HeroPillButton(
                    modifier = Modifier.weight(1f),
                    text = when {
                        !isRunning -> "未启用门控"
                        !gateSupported -> "TUN 不支持门控"
                        isPaused -> "恢复代理"
                        else -> "暂停直连"
                    },
                    onColoredCard = isRunning,
                    enabled = !busy && isRunning && gateSupported,
                    onClick = onToggleGate,
                )
                HeroPillButton(
                    modifier = Modifier.weight(1f),
                    text = "重启核心",
                    onColoredCard = isRunning,
                    enabled = !busy && isRunning,
                    onClick = onRestartCore,
                )
            }
        }
    }
}

@Composable
private fun HeroPillButton(
    text: String,
    onColoredCard: Boolean,
    enabled: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val bg = if (onColoredCard) {
        Color.White.copy(alpha = 0.20f)
    } else {
        MaterialTheme.colorScheme.surfaceVariant
    }
    val fg = if (onColoredCard) {
        Color.White
    } else {
        MaterialTheme.colorScheme.onSurfaceVariant
    }
    Box(
        modifier = modifier
            .clip(RoundedCornerShape(13.dp))
            .background(bg)
            .clickable(enabled = enabled, onClick = onClick)
            .padding(vertical = 10.dp, horizontal = 10.dp),
        contentAlignment = Alignment.Center,
    ) {
        Text(
            text = text,
            fontSize = 13.sp,
            fontWeight = FontWeight.SemiBold,
            color = if (enabled) fg else fg.copy(alpha = 0.5f),
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

@Composable
private fun MetricCard(
    label: String,
    value: String,
    sub: String,
    modifier: Modifier = Modifier,
) {
    HyperCard(modifier = modifier, contentPaddingDp = 15) {
        Text(
            text = label,
            fontSize = 12.sp,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Spacer(modifier = Modifier.height(6.dp))
        Text(
            text = value,
            fontSize = 17.sp,
            fontWeight = FontWeight.Bold,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
        Spacer(modifier = Modifier.height(3.dp))
        Text(
            text = sub,
            fontSize = 11.sp,
            color = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.8f),
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

@Composable
private fun ConnectivityProbesRow(
    probes: List<ConnectivityProbeItem>,
    onRefreshClick: () -> Unit,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onRefreshClick),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        for (probe in probes) {
            val (dotColor, valueColor, valueText) = when {
                probe.isTesting && probe.delayMs == null ->
                    Triple(MaterialTheme.colorScheme.primary, MaterialTheme.colorScheme.primary, "测速中")
                probe.delayMs == null ->
                    Triple(
                        MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.45f),
                        MaterialTheme.colorScheme.onSurfaceVariant,
                        "--",
                    )
                probe.delayMs < 0 ->
                    Triple(HyperOsTokens.Danger, HyperOsTokens.Danger, "超时")
                probe.delayMs < 200 ->
                    Triple(HyperOsTokens.Success, HyperOsTokens.Success, "${probe.delayMs}ms")
                probe.delayMs < 500 ->
                    Triple(HyperOsTokens.Warning, HyperOsTokens.Warning, "${probe.delayMs}ms")
                else ->
                    Triple(HyperOsTokens.Danger, HyperOsTokens.Danger, "${probe.delayMs}ms")
            }

            Row(
                modifier = Modifier
                    .weight(1f)
                    .clip(RoundedCornerShape(10.dp))
                    .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f))
                    .padding(horizontal = 8.dp, vertical = 6.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(5.dp),
                    modifier = Modifier.weight(1f),
                ) {
                    Box(
                        modifier = Modifier
                            .size(6.dp)
                            .clip(CircleShape)
                            .background(dotColor),
                    )
                    Text(
                        text = probe.target.label,
                        fontSize = 11.sp,
                        fontWeight = FontWeight.Medium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                Text(
                    text = valueText,
                    style = MaterialTheme.typography.labelSmall.copy(
                        fontSize = 11.sp,
                        fontWeight = FontWeight.SemiBold,
                        fontFeatureSettings = "tnum",
                    ),
                    color = valueColor,
                    maxLines = 1,
                )
            }
        }
    }
}
