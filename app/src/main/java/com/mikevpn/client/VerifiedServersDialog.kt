package com.mikevpn.client

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.mikevpn.client.autoconnect.ServerScanState
import com.mikevpn.client.autoconnect.VerifiedServerItem
import com.mikevpn.client.autoconnect.VerifiedServerStore
import kotlinx.coroutines.delay

private enum class ServerFilter { ALL, FAST, RU_WL }

internal fun latencyColor(latencyMs: Long?): Color = when {
    latencyMs == null -> Color(0xFF98A4CB)
    latencyMs <= 500L -> Color(0xFF3DF2B0)
    latencyMs <= 1_200L -> Color(0xFF7CF7D4)
    latencyMs <= 2_500L -> Color(0xFFFFC857)
    else -> Color(0xFFFF6B7A)
}

internal fun signalBarsFor(latencyMs: Long): Int = when {
    latencyMs <= 1_200L -> 3
    latencyMs <= 2_500L -> 2
    else -> 1
}

@Composable
internal fun VerifiedServersDialog(
    servers: List<VerifiedServerItem>,
    scanState: ServerScanState,
    activeServerId: String?,
    whitelistBypassEnabled: Boolean,
    onSelect: (VerifiedServerItem) -> Unit,
    onStartScan: (clearExisting: Boolean) -> Unit,
    onStopScan: () -> Unit,
    onDismiss: () -> Unit,
) {
    var filter by remember(whitelistBypassEnabled) { mutableStateOf(ServerFilter.ALL) }
    var nowMs by remember { mutableLongStateOf(System.currentTimeMillis()) }
    LaunchedEffect(Unit) {
        while (true) {
            delay(30_000L)
            nowMs = System.currentTimeMillis()
        }
    }

    val pool = remember(servers, whitelistBypassEnabled) {
        if (whitelistBypassEnabled) servers.filter { it.isRuWhitelist } else servers
    }
    val fastCount = remember(pool) { pool.count { it.latencyMs <= 1_500L } }
    val ruCount = remember(pool) { pool.count { it.isRuWhitelist } }
    val visible = remember(pool, filter) {
        when (filter) {
            ServerFilter.ALL -> pool
            ServerFilter.FAST -> pool.filter { it.latencyMs <= 1_500L }
            ServerFilter.RU_WL -> pool.filter { it.isRuWhitelist }
        }
    }

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false),
    ) {
        Box(
            modifier = Modifier
                .fillMaxSize()
                .background(Color(0xBC030612))
                .clickable(
                    interactionSource = remember { MutableInteractionSource() },
                    indication = null,
                    onClick = onDismiss,
                )
                .padding(horizontal = 14.dp, vertical = 24.dp),
            contentAlignment = Alignment.BottomCenter,
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .widthIn(max = 520.dp)
                    .fillMaxHeight(0.86f)
                    .clip(RoundedCornerShape(26.dp))
                    .background(Brush.verticalGradient(listOf(Color(0xFF0E1636), Color(0xFF080D22))))
                    .border(1.dp, Color.White.copy(alpha = 0.12f), RoundedCornerShape(26.dp))
                    .clickable(
                        interactionSource = remember { MutableInteractionSource() },
                        indication = null,
                        onClick = {},
                    )
                    .padding(horizontal = 18.dp, vertical = 18.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(Modifier.weight(1f)) {
                        Text(
                            text = "Проверенные серверы",
                            color = Color(0xFFEEF2FF),
                            fontSize = 19.sp,
                            fontWeight = FontWeight.Bold,
                        )
                        Spacer(Modifier.height(2.dp))
                        Text(
                            text = if (whitelistBypassEnabled) {
                                "Режим обхода белых списков · только RU / WL"
                            } else {
                                "Только 100% рабочие по HTTPS на вашем телефоне"
                            },
                            color = if (whitelistBypassEnabled) Color(0xFF7CF7D4) else Color(0xFF98A4CB),
                            fontSize = 12.sp,
                        )
                    }
                    Box(
                        modifier = Modifier
                            .size(34.dp)
                            .clip(CircleShape)
                            .background(Color.White.copy(alpha = 0.08f))
                            .clickable(onClick = onDismiss),
                        contentAlignment = Alignment.Center,
                    ) {
                        Text("✕", color = Color(0xFFEEF2FF), fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
                    }
                }

                Spacer(Modifier.height(14.dp))

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    if (scanState.isScanning) {
                        SheetActionButton(
                            label = "Остановить поиск",
                            accent = Color(0xFFFFC857),
                            filled = false,
                            modifier = Modifier.weight(1f),
                            onClick = onStopScan,
                        )
                    } else {
                        SheetActionButton(
                            label = when {
                                pool.isEmpty() && whitelistBypassEnabled -> "Найти RU / WL серверы"
                                pool.isEmpty() -> "Найти рабочие серверы"
                                else -> "Найти ещё быстрее"
                            },
                            accent = Color(0xFF3DF2B0),
                            filled = true,
                            modifier = Modifier.weight(1f),
                            onClick = { onStartScan(false) },
                        )
                        if (servers.isNotEmpty()) {
                            SheetActionButton(
                                label = "Обновить",
                                accent = Color(0xFF8C9BFF),
                                filled = false,
                                onClick = { onStartScan(true) },
                            )
                        }
                    }
                }

                if (scanState.isScanning) {
                    Spacer(Modifier.height(12.dp))
                    LinearProgressIndicator(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(4.dp)
                            .clip(RoundedCornerShape(50)),
                        color = Color(0xFFFFC857),
                        trackColor = Color(0xFFFFC857).copy(alpha = 0.16f),
                    )
                    Spacer(Modifier.height(6.dp))
                    val counters = if (scanState.total > 0) {
                        " · TCP: ${scanState.reachable} · проверено: ${scanState.probed}/${scanState.total}"
                    } else {
                        ""
                    }
                    Text(
                        text = "${scanState.step.ifBlank { "Ищем рабочие серверы…" }}$counters",
                        color = Color(0xFF98A4CB),
                        fontSize = 12.sp,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                    )
                } else if (!scanState.error.isNullOrBlank() && pool.isEmpty()) {
                    Spacer(Modifier.height(10.dp))
                    Text(
                        text = scanState.error,
                        color = Color(0xFFFF6B7A),
                        fontSize = 12.sp,
                        lineHeight = 17.sp,
                    )
                }

                if (pool.isNotEmpty()) {
                    Spacer(Modifier.height(12.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        FilterChipPill(
                            label = "Все (${pool.size})",
                            selected = filter == ServerFilter.ALL,
                            onClick = { filter = ServerFilter.ALL },
                        )
                        FilterChipPill(
                            label = "Быстрые ($fastCount)",
                            selected = filter == ServerFilter.FAST,
                            onClick = { filter = ServerFilter.FAST },
                        )
                        if (!whitelistBypassEnabled && ruCount > 0) {
                            FilterChipPill(
                                label = "RU / WL ($ruCount)",
                                selected = filter == ServerFilter.RU_WL,
                                onClick = { filter = ServerFilter.RU_WL },
                            )
                        }
                    }
                }

                Spacer(Modifier.height(12.dp))
                Box(
                    Modifier
                        .fillMaxWidth()
                        .height(1.dp)
                        .background(Color.White.copy(alpha = 0.08f)),
                )

                if (visible.isEmpty()) {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .weight(1f)
                            .padding(horizontal = 16.dp),
                        contentAlignment = Alignment.Center,
                    ) {
                        Column(horizontalAlignment = Alignment.CenterHorizontally) {
                            Text(
                                text = when {
                                    scanState.isScanning -> "Ищем быстрые серверы…"
                                    pool.isNotEmpty() -> "В этом фильтре пока пусто"
                                    whitelistBypassEnabled -> "RU / WL серверы ещё не найдены"
                                    else -> "Список пока пуст"
                                },
                                color = Color(0xFFEEF2FF),
                                fontSize = 16.sp,
                                fontWeight = FontWeight.SemiBold,
                                textAlign = TextAlign.Center,
                            )
                            Spacer(Modifier.height(6.dp))
                            Text(
                                text = when {
                                    scanState.isScanning ->
                                        "Рабочие серверы появятся здесь сразу после проверки — самые быстрые сверху."
                                    pool.isNotEmpty() ->
                                        "Выберите вкладку «Все» или нажмите «Найти ещё быстрее»."
                                    whitelistBypassEnabled ->
                                        "Нажмите «Найти RU / WL серверы» — приложение проверит только узлы для обхода белых списков."
                                    else ->
                                        "Нажмите «Найти рабочие серверы» — приложение проверит ключи прямо с вашего телефона и отсортирует их по пингу."
                                },
                                color = Color(0xFF98A4CB),
                                fontSize = 13.sp,
                                lineHeight = 18.sp,
                                textAlign = TextAlign.Center,
                            )
                        }
                    }
                } else {
                    LazyColumn(
                        modifier = Modifier
                            .fillMaxWidth()
                            .weight(1f),
                        contentPadding = PaddingValues(vertical = 10.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        items(visible, key = { it.id }) { item ->
                            ServerRow(
                                item = item,
                                nowMs = nowMs,
                                isActive = item.id == activeServerId,
                                onClick = { onSelect(item) },
                            )
                        }
                    }
                }

                Spacer(Modifier.height(4.dp))
                Text(
                    text = "Нажмите на любой сервер, чтобы сразу подключиться. Поиск работает даже при включённом VPN.",
                    color = Color(0xFF68749B),
                    fontSize = 11.sp,
                    textAlign = TextAlign.Center,
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        }
    }
}

@Composable
private fun ServerRow(
    item: VerifiedServerItem,
    nowMs: Long,
    isActive: Boolean,
    onClick: () -> Unit,
) {
    val pingTint = latencyColor(item.latencyMs)
    val borderColor = if (isActive) Color(0xFF3DF2B0).copy(alpha = 0.65f) else Color.White.copy(alpha = 0.09f)
    val bgColor = if (isActive) Color(0xFF3DF2B0).copy(alpha = 0.11f) else Color.White.copy(alpha = 0.04f)
    val ageLabel = VerifiedServerStore.formatAgeRu(item.verifiedAtMillis, nowMs)

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(16.dp))
            .background(bgColor)
            .border(1.dp, borderColor, RoundedCornerShape(16.dp))
            .clickable(onClick = onClick)
            .padding(horizontal = 14.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(Modifier.weight(1f)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    text = item.label,
                    color = Color(0xFFEEF2FF),
                    fontSize = 14.sp,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f, fill = false),
                )
                if (isActive) {
                    Spacer(Modifier.width(7.dp))
                    TagPill("Активен", Color(0xFF3DF2B0))
                }
            }
            Spacer(Modifier.height(5.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                TagPill(item.securityLabel, Color(0xFF8C9BFF))
                TagPill(item.transportLabel, Color(0xFF98A4CB))
                if (item.isRuWhitelist) {
                    TagPill("RU / WL", Color(0xFF7CF7D4))
                }
            }
        }
        Spacer(Modifier.width(10.dp))
        Column(horizontalAlignment = Alignment.End) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                SignalBars(bars = signalBarsFor(item.latencyMs), color = pingTint)
                Spacer(Modifier.width(6.dp))
                Text(
                    text = "${item.latencyMs} мс",
                    color = pingTint,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.Bold,
                    fontFamily = FontFamily.Monospace,
                )
            }
            Spacer(Modifier.height(2.dp))
            Text(
                text = ageLabel,
                color = Color(0xFF68749B),
                fontSize = 10.sp,
            )
        }
    }
}

@Composable
private fun SignalBars(bars: Int, color: Color) {
    Canvas(Modifier.size(width = 14.dp, height = 12.dp)) {
        val w = size.width
        val h = size.height
        val barWidth = w * 0.24f
        val gap = (w - barWidth * 3f) / 2f
        val heights = floatArrayOf(0.42f, 0.70f, 1.0f)
        for (i in 0..2) {
            val bh = h * heights[i]
            drawRoundRect(
                color = if (i < bars) color else Color.White.copy(alpha = 0.16f),
                topLeft = Offset(i * (barWidth + gap), h - bh),
                size = Size(barWidth, bh),
                cornerRadius = CornerRadius(barWidth / 2f, barWidth / 2f),
            )
        }
    }
}

@Composable
private fun TagPill(text: String, color: Color) {
    Box(
        modifier = Modifier
            .clip(RoundedCornerShape(6.dp))
            .background(color.copy(alpha = 0.13f))
            .border(0.75.dp, color.copy(alpha = 0.30f), RoundedCornerShape(6.dp))
            .padding(horizontal = 6.dp, vertical = 2.dp),
    ) {
        Text(text = text, color = color, fontSize = 10.sp, fontWeight = FontWeight.Medium)
    }
}

@Composable
private fun FilterChipPill(label: String, selected: Boolean, onClick: () -> Unit) {
    val bg = if (selected) Color(0xFF8C9BFF).copy(alpha = 0.22f) else Color.White.copy(alpha = 0.05f)
    val border = if (selected) Color(0xFF8C9BFF).copy(alpha = 0.65f) else Color.White.copy(alpha = 0.10f)
    val ink = if (selected) Color(0xFFEEF2FF) else Color(0xFF98A4CB)
    Box(
        modifier = Modifier
            .clip(RoundedCornerShape(50))
            .background(bg)
            .border(1.dp, border, RoundedCornerShape(50))
            .clickable(onClick = onClick)
            .padding(horizontal = 12.dp, vertical = 6.dp),
    ) {
        Text(text = label, color = ink, fontSize = 12.sp, fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal)
    }
}

@Composable
private fun SheetActionButton(
    label: String,
    accent: Color,
    filled: Boolean,
    modifier: Modifier = Modifier,
    onClick: () -> Unit,
) {
    val bg = if (filled) accent else accent.copy(alpha = 0.12f)
    val ink = if (filled) Color(0xFF061A13) else accent
    Box(
        modifier = modifier
            .clip(RoundedCornerShape(14.dp))
            .background(bg)
            .border(1.dp, accent.copy(alpha = if (filled) 0.9f else 0.45f), RoundedCornerShape(14.dp))
            .clickable(onClick = onClick)
            .padding(horizontal = 14.dp, vertical = 11.dp),
        contentAlignment = Alignment.Center,
    ) {
        Text(text = label, color = ink, fontSize = 13.sp, fontWeight = FontWeight.SemiBold, maxLines = 1)
    }
}
