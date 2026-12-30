package com.surfing.app.feature.nodes

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateContentSize
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.asPaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBars
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.surfing.app.core.designsystem.BadgeTone
import com.surfing.app.core.designsystem.DelayBadge
import com.surfing.app.core.designsystem.HyperBadge
import com.surfing.app.core.designsystem.HyperCard
import com.surfing.app.core.designsystem.HyperCardShape
import com.surfing.app.core.designsystem.HyperMotionTokens
import com.surfing.app.core.designsystem.HyperOsTokens
import com.surfing.app.core.designsystem.LocalMotionReduced
import com.surfing.app.data.ExpandableGroupUi
import com.surfing.app.data.GroupSelectionMode
import com.surfing.app.data.ProxyNodeUi

@Composable
fun NodesScreen(
    state: NodesUiState,
    onRefresh: () -> Unit,
    onToggleExpand: (String) -> Unit,
    onSelectGroupAuto: (String) -> Unit,
    onLockNode: (String, String) -> Unit,
    onTestAll: () -> Unit,
    onTestGroup: (String) -> Unit,
    onTestNode: (String) -> Unit,
    onToggleSort: () -> Unit,
    onUpdateProviders: () -> Unit,
) {
    LaunchedEffect(Unit) {
        if (state.groups.isEmpty() && !state.isLoading) {
            onRefresh()
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 18.dp, vertical = 6.dp),
    ) {
        // 顶部精简 3 按钮工具条（移除横向策略组胶囊条与连接弹窗）
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(bottom = 12.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Button(
                onClick = onTestAll,
                enabled = !state.isTestingAny && state.groups.any { it.canExpand },
                modifier = Modifier.weight(1.3f),
                shape = RoundedCornerShape(14.dp),
                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 10.dp),
            ) {
                Text(
                    text = if (state.isTestingAny) "测速中..." else "⚡ 一键测速",
                    fontSize = 13.sp,
                    maxLines = 1,
                )
            }
            OutlinedButton(
                onClick = onToggleSort,
                shape = RoundedCornerShape(14.dp),
                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 10.dp),
            ) {
                Text(
                    text = if (state.sortByDelay) "恢复原序" else "按延迟",
                    fontSize = 13.sp,
                    maxLines = 1,
                )
            }
            OutlinedButton(
                onClick = onUpdateProviders,
                enabled = !state.isUpdatingSub,
                shape = RoundedCornerShape(14.dp),
                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 10.dp),
            ) {
                Text(
                    text = if (state.isUpdatingSub) "更新中" else "更新订阅",
                    fontSize = 13.sp,
                    maxLines = 1,
                )
            }
        }

        state.errorMessage?.let { err ->
            HyperCard(onClick = onRefresh) {
                Text(
                    text = "核心未运行或无法加载节点（点击重试）",
                    style = MaterialTheme.typography.titleSmall,
                    color = HyperOsTokens.Danger,
                    fontWeight = FontWeight.Bold,
                )
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    text = err,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            return
        }

        if (state.groups.isEmpty()) {
            HyperCard(onClick = onRefresh) {
                Text(
                    text = if (state.isLoading) "正在加载策略组与节点..." else "暂无可用策略组，点击刷新",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            return
        }

        val navBottom = WindowInsets.navigationBars.asPaddingValues().calculateBottomPadding()
        val reduced = LocalMotionReduced.current

        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            verticalArrangement = Arrangement.spacedBy(12.dp),
            contentPadding = PaddingValues(bottom = 104.dp + navBottom),
        ) {
            items(state.groups, key = { it.name }) { group ->
                val expanded = group.name in state.expandedGroupNames
                val displayedNodes = state.nodesForGroup(group)
                val effectiveDelay = state.effectiveDelayFor(group)
                val isGroupTesting = group.name in state.testingGroups

                ExpandableGroupCard(
                    modifier = Modifier.animateItem(
                        placementSpec = HyperMotionTokens.listItemPlacement(reduced),
                    ),
                    group = group,
                    expanded = expanded,
                    effectiveDelayMs = effectiveDelay,
                    isGroupTesting = isGroupTesting,
                    displayedNodes = displayedNodes,
                    testingNodes = state.testingNodes,
                    onToggleExpand = { onToggleExpand(group.name) },
                    onSelectAuto = { onSelectGroupAuto(group.name) },
                    onTestGroup = { onTestGroup(group.name) },
                    onLockNode = { nodeName -> onLockNode(group.name, nodeName) },
                    onTestSingleNode = onTestNode,
                )
            }
        }
    }
}

@Composable
private fun ExpandableGroupCard(
    group: ExpandableGroupUi,
    expanded: Boolean,
    effectiveDelayMs: Int?,
    isGroupTesting: Boolean,
    displayedNodes: List<ProxyNodeUi>,
    testingNodes: Set<String>,
    onToggleExpand: () -> Unit,
    onSelectAuto: () -> Unit,
    onTestGroup: () -> Unit,
    onLockNode: (String) -> Unit,
    onTestSingleNode: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    val active = group.isPrimaryActive
    val reduced = LocalMotionReduced.current
    val chevronRotation by animateFloatAsState(
        targetValue = if (expanded) 180f else 0f,
        animationSpec = HyperMotionTokens.floatFast(reduced),
        label = "node_group_chevron_${group.name}",
    )
    val borderColor = if (active) {
        MaterialTheme.colorScheme.primary
    } else {
        MaterialTheme.colorScheme.onSurface.copy(alpha = 0.06f)
    }

    Surface(
        modifier = modifier
            .fillMaxWidth()
            .animateContentSize(HyperMotionTokens.expandSpringSize(reduced)),
        shape = HyperCardShape,
        color = MaterialTheme.colorScheme.surface,
        border = BorderStroke(if (active) 1.5.dp else 1.dp, borderColor),
        shadowElevation = if (active) 2.dp else 1.dp,
    ) {
        Column(modifier = Modifier.fillMaxWidth()) {
            // 卡片头部（点击展开/折叠；不可展开的直连卡片点击即启用）
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable(onClick = onToggleExpand)
                    .padding(horizontal = 16.dp, vertical = 14.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Row(
                        modifier = Modifier.weight(1f).padding(end = 8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Text(
                            text = group.name,
                            fontSize = 15.sp,
                            fontWeight = FontWeight.Bold,
                            color = if (active) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurface,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                        val (modeLabel, modeTone) = when (group.mode) {
                            GroupSelectionMode.DIRECT -> "直连" to BadgeTone.GREEN
                            GroupSelectionMode.AUTO_OPTIMAL -> "自动优选" to if (active) BadgeTone.BLUE else BadgeTone.GRAY
                            GroupSelectionMode.CUSTOM_LOCKED -> "🔒 自定义锁定" to BadgeTone.AMBER
                        }
                        HyperBadge(text = modeLabel, tone = modeTone)
                    }

                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        if (group.canExpand && (!active || group.mode == GroupSelectionMode.CUSTOM_LOCKED)) {
                            HyperBadge(
                                text = "选用自动",
                                tone = BadgeTone.BLUE,
                                onClick = onSelectAuto,
                            )
                        }
                        if (group.canExpand) {
                            Text(
                                text = "▾",
                                fontSize = 16.sp,
                                fontWeight = FontWeight.Bold,
                                color = if (expanded) {
                                    MaterialTheme.colorScheme.primary
                                } else {
                                    MaterialTheme.colorScheme.onSurfaceVariant
                                },
                                modifier = Modifier.graphicsLayer { rotationZ = chevronRotation },
                            )
                        } else if (active) {
                            HyperBadge(text = "使用中", tone = BadgeTone.GREEN)
                        }
                    }
                }

                Spacer(modifier = Modifier.height(6.dp))

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    val subtitle = buildString {
                        if (group.mode == GroupSelectionMode.DIRECT) {
                            append("全局流量直接出站，不经过代理节点")
                        } else {
                            val currentLabel = group.effectiveNodeName.ifBlank { "待内核优选" }
                            append("当前：$currentLabel")
                            if (group.nodes.isNotEmpty()) {
                                append(" · ${group.nodes.size} 节点")
                            }
                        }
                    }
                    Text(
                        text = subtitle,
                        fontSize = 12.sp,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f).padding(end = 8.dp),
                    )
                    if (group.canExpand) {
                        DelayBadge(
                            delayMs = effectiveDelayMs,
                            testing = isGroupTesting,
                            onClick = onTestGroup,
                        )
                    }
                }
            }

            // 展开区域：自动最优首项 + 全部子节点（含稳定性徽标与延迟胶囊）
            AnimatedVisibility(
                visible = expanded && group.canExpand,
                enter = fadeIn(HyperMotionTokens.floatFast(reduced)) +
                    expandVertically(HyperMotionTokens.expandSpringSize(reduced)),
                exit = fadeOut(HyperMotionTokens.tabFadeOut(reduced)) +
                    shrinkVertically(HyperMotionTokens.expandSpringSize(reduced)),
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(start = 12.dp, end = 12.dp, bottom = 14.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    HorizontalDivider(color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.06f))

                    // 首项：✨ 自动最优（支持自动优选或纯 url-test 组）
                    if (group.autoInnerGroupName != null || !group.isSelectable) {
                        val autoSelected = active && group.mode == GroupSelectionMode.AUTO_OPTIMAL
                        AutoOptimalRow(
                            selected = autoSelected,
                            effectiveNodeName = group.effectiveNodeName,
                            onClick = onSelectAuto,
                        )
                    }

                    if (displayedNodes.isEmpty()) {
                        Text(
                            text = "该策略组暂无可用子节点",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 6.dp),
                        )
                    } else {
                        for (node in displayedNodes) {
                            val isLockedHere = active &&
                                group.mode == GroupSelectionMode.CUSTOM_LOCKED &&
                                group.effectiveNodeName == node.name
                            val isAutoPickedHere = active &&
                                group.mode == GroupSelectionMode.AUTO_OPTIMAL &&
                                group.effectiveNodeName == node.name
                            NodeSubItemRow(
                                node = node,
                                isLocked = isLockedHere,
                                isAutoPicked = isAutoPickedHere,
                                testing = node.name in testingNodes,
                                onSelect = { onLockNode(node.name) },
                                onTestSingle = { onTestSingleNode(node.name) },
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun AutoOptimalRow(
    selected: Boolean,
    effectiveNodeName: String,
    onClick: () -> Unit,
) {
    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick),
        shape = RoundedCornerShape(14.dp),
        color = if (selected) {
            MaterialTheme.colorScheme.primaryContainer
        } else {
            MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f)
        },
        border = BorderStroke(
            width = if (selected) 1.5.dp else 1.dp,
            color = if (selected) {
                MaterialTheme.colorScheme.primary
            } else {
                MaterialTheme.colorScheme.onSurface.copy(alpha = 0.05f)
            },
        ),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                Text(
                    text = "✨ 自动最优（内核自动测速优选）",
                    fontSize = 13.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = if (selected) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurface,
                )
                if (effectiveNodeName.isNotBlank()) {
                    Text(
                        text = "当前优选：$effectiveNodeName",
                        fontSize = 11.sp,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }
            HyperBadge(
                text = if (selected) "已启用" else "切换自动",
                tone = if (selected) BadgeTone.BLUE else BadgeTone.GRAY,
            )
        }
    }
}

@Composable
private fun NodeSubItemRow(
    node: ProxyNodeUi,
    isLocked: Boolean,
    isAutoPicked: Boolean,
    testing: Boolean,
    onSelect: () -> Unit,
    onTestSingle: () -> Unit,
) {
    val highlight = isLocked || isAutoPicked
    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onSelect),
        shape = RoundedCornerShape(14.dp),
        color = when {
            isLocked -> MaterialTheme.colorScheme.primaryContainer
            isAutoPicked -> HyperOsTokens.Success.copy(alpha = 0.08f)
            else -> MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.35f)
        },
        border = BorderStroke(
            width = if (highlight) 1.2.dp else 1.dp,
            color = when {
                isLocked -> MaterialTheme.colorScheme.primary
                isAutoPicked -> HyperOsTokens.Success.copy(alpha = 0.55f)
                else -> MaterialTheme.colorScheme.onSurface.copy(alpha = 0.05f)
            },
        ),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                Text(
                    text = if (isLocked) "🔒 ${node.name}" else node.name,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = if (isLocked) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Spacer(modifier = Modifier.height(2.dp))
                val subtitle = buildString {
                    append(node.protocol)
                    if (node.udp) append(" · UDP")
                    if (isAutoPicked) append(" · 当前优选")
                }
                Text(
                    text = subtitle,
                    fontSize = 11.sp,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                HyperBadge(
                    text = node.stability.level.label,
                    tone = node.stability.level.tone,
                )
                DelayBadge(
                    delayMs = node.delayMs,
                    testing = testing,
                    onClick = onTestSingle,
                )
            }
        }
    }
}
