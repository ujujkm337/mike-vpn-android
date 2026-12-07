package com.mikevpn.client

import android.Manifest
import android.app.Activity
import android.app.StatusBarManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.drawable.Icon
import android.net.VpnService
import android.os.Build
import android.os.SystemClock
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.Crossfade
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.systemBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import com.mikevpn.client.autoconnect.ServerScanState
import com.mikevpn.client.autoconnect.VerifiedServerItem
import com.mikevpn.client.autoconnect.VerifiedServerScanner
import com.mikevpn.client.autoconnect.VerifiedServerStore
import com.mikevpn.client.data.MikeVpnPreferences
import com.mikevpn.client.engine.MikeVpnService
import com.mikevpn.client.engine.MikeVpnTileService
import com.mikevpn.client.engine.VpnPhase
import com.mikevpn.client.engine.VpnRuntimeState
import com.mikevpn.client.engine.VpnUiState
import com.mikevpn.client.policy.AppRoutingMode
import com.mikevpn.client.policy.RussianAppBypassPresets
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext

/** User-facing build: one-button smart auto-connect, whitelist bypass toggle and verified picker. */
@Composable
internal fun VariantRoot() {
    MaterialTheme(
        colorScheme = darkColorScheme(
            primary = Accent.Idle,
            background = Color(0xFF060A18),
            surface = Color(0xFF0E1530),
            onSurface = Ink.Primary,
        ),
    ) {
        ConsumerHome()
    }
}

private object Accent {
    val Idle = Color(0xFF8C9BFF)
    val Working = Color(0xFFFFC857)
    val Connected = Color(0xFF3DF2B0)
    val Whitelist = Color(0xFF7CF7D4)
    val Error = Color(0xFFFF6B7A)
}

private object Ink {
    val Primary = Color(0xFFEEF2FF)
    val Secondary = Color(0xFF98A4CB)
    val Muted = Color(0xFF68749B)
}

private sealed interface PendingVpnCommand {
    data object AutoConnect : PendingVpnCommand
    data object Reconnect : PendingVpnCommand
    data object SwitchServer : PendingVpnCommand
    data class ConnectVerified(val serverId: String) : PendingVpnCommand
}

private const val TAP_DEBOUNCE_MS = 450L

@Composable
private fun ConsumerHome() {
    val context = LocalContext.current
    val haptic = LocalHapticFeedback.current
    val vpn by VpnRuntimeState.state.collectAsState()
    val verifiedServers by VerifiedServerStore.servers.collectAsState()
    val scanState by VerifiedServerStore.scanState.collectAsState()
    val preferences = remember { MikeVpnPreferences(context) }

    var whitelistBypass by remember { mutableStateOf(preferences.isWhitelistBypassEnabled()) }
    var adBlock by remember { mutableStateOf(preferences.isAdBlockEnabled()) }
    var appMode by remember { mutableStateOf(preferences.appRoutingMode()) }
    var selectedPackages by remember { mutableStateOf(preferences.selectedPackages()) }
    var autoExcludeRu by remember { mutableStateOf(preferences.isAutoExcludeRussianApps()) }
    var ruOptOut by remember { mutableStateOf(preferences.russianPresetOptOut()) }
    var routingSignature by remember { mutableStateOf(preferences.appRoutingConfigSignature()) }
    var installedPackages by remember { mutableStateOf<Set<String>>(emptySet()) }
    var tileAdded by remember { mutableStateOf(preferences.isQsTileAdded()) }
    var showLicenses by remember { mutableStateOf(false) }
    var showServers by remember { mutableStateOf(false) }
    var showApps by remember { mutableStateOf(false) }
    var lastTapMs by remember { mutableLongStateOf(0L) }
    var pendingCommand by remember { mutableStateOf<PendingVpnCommand>(PendingVpnCommand.AutoConnect) }

    LaunchedEffect(showApps) {
        if (!showApps) {
            installedPackages = withContext(Dispatchers.IO) { loadInstalledLaunchablePackages(context) }
            tileAdded = preferences.isQsTileAdded()
        }
    }

    val effectiveAppCount = remember(appMode, selectedPackages, autoExcludeRu, ruOptOut, installedPackages) {
        if (installedPackages.isEmpty()) {
            selectedPackages.size
        } else {
            RussianAppBypassPresets.resolveEffectivePackages(
                mode = appMode,
                manualSelected = selectedPackages,
                autoExcludeRussianApps = autoExcludeRu,
                russianPresetOptOut = ruOptOut,
                installedPackages = installedPackages,
            ).count { it in installedPackages }
        }
    }

    val hasPendingApply = vpn.phase == VpnPhase.CONNECTED && (
        (vpn.activeWhitelistBypass != null && vpn.activeWhitelistBypass != whitelistBypass) ||
            (vpn.activeAdBlock != null && vpn.activeAdBlock != adBlock) ||
            (vpn.activeAppRoutingSignature != null && vpn.activeAppRoutingSignature != routingSignature)
        )

    fun allowTap(): Boolean {
        val now = SystemClock.elapsedRealtime()
        if (now - lastTapMs < TAP_DEBOUNCE_MS) return false
        lastTapMs = now
        return true
    }

    val executeCommand: (PendingVpnCommand) -> Unit = { cmd ->
        when (cmd) {
            PendingVpnCommand.AutoConnect -> startServiceAction(context, MikeVpnService.ACTION_AUTO_CONNECT)
            PendingVpnCommand.Reconnect -> startServiceAction(context, MikeVpnService.ACTION_RECONNECT)
            PendingVpnCommand.SwitchServer -> startServiceAction(context, MikeVpnService.ACTION_SWITCH_SERVER)
            is PendingVpnCommand.ConnectVerified -> startConnectVerified(context, cmd.serverId)
        }
    }

    val permissionLauncher = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        if (result.resultCode == Activity.RESULT_OK) executeCommand(pendingCommand)
        else Toast.makeText(context, "Для работы VPN нужно разрешение", Toast.LENGTH_SHORT).show()
    }

    val prepareAndRun: (PendingVpnCommand) -> Unit = { cmd ->
        pendingCommand = cmd
        val intent = VpnService.prepare(context)
        if (intent == null) executeCommand(cmd) else permissionLauncher.launch(intent)
    }

    // Notification permission only affects the status notification; connecting continues either way.
    val notificationLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {
        prepareAndRun(pendingCommand)
    }

    val launchWithPermissions: (PendingVpnCommand) -> Unit = { cmd ->
        pendingCommand = cmd
        val needsNotificationPermission = Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        if (needsNotificationPermission) {
            notificationLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        } else {
            prepareAndRun(cmd)
        }
    }

    val tileAutoConnectReq by VpnRuntimeState.autoConnectRequests.collectAsState()
    LaunchedEffect(tileAutoConnectReq) {
        if (VpnRuntimeState.consumeAutoConnectFromTile() &&
            (vpn.phase == VpnPhase.DISCONNECTED || vpn.phase == VpnPhase.ERROR)
        ) {
            launchWithPermissions(PendingVpnCommand.AutoConnect)
        }
    }

    val onPress: () -> Unit = {
        if (allowTap()) {
            haptic.performHapticFeedback(HapticFeedbackType.LongPress)
            when (vpn.phase) {
                VpnPhase.CONNECTING, VpnPhase.CONNECTED, VpnPhase.WAITING_NETWORK -> context.startService(
                    Intent(context, MikeVpnService::class.java).setAction(MikeVpnService.ACTION_DISCONNECT),
                )
                VpnPhase.DISCONNECTED, VpnPhase.ERROR -> launchWithPermissions(PendingVpnCommand.AutoConnect)
            }
        }
    }

    val accent by animateColorAsState(
        targetValue = when (vpn.phase) {
            VpnPhase.DISCONNECTED -> if (whitelistBypass) Accent.Whitelist else Accent.Idle
            VpnPhase.CONNECTING, VpnPhase.WAITING_NETWORK -> Accent.Working
            VpnPhase.CONNECTED -> Accent.Connected
            VpnPhase.ERROR -> Accent.Error
        },
        animationSpec = tween(550),
        label = "accent",
    )

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(Brush.verticalGradient(listOf(Color(0xFF060A18), Color(0xFF0A1130), Color(0xFF151040)))),
        contentAlignment = Alignment.TopCenter,
    ) {
        // Soft state-coloured aurora behind the button.
        Canvas(Modifier.fillMaxSize()) {
            drawCircle(
                brush = Brush.radialGradient(
                    colors = listOf(accent.copy(alpha = 0.22f), Color.Transparent),
                    center = Offset(size.width / 2f, size.height * 0.36f),
                    radius = size.minDimension * 0.92f,
                ),
                radius = size.minDimension * 0.92f,
                center = Offset(size.width / 2f, size.height * 0.36f),
            )
        }

        BoxWithConstraints(
            modifier = Modifier
                .fillMaxSize()
                .systemBarsPadding(),
        ) {
            val minViewportHeight = maxHeight
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .verticalScroll(rememberScrollState()),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .widthIn(max = 520.dp)
                        .heightIn(min = minViewportHeight)
                        .padding(horizontal = 22.dp, vertical = 14.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.SpaceBetween,
                ) {
                    Brand(whitelistActive = whitelistBypass)

                    Column(
                        modifier = Modifier.padding(vertical = 8.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                    ) {
                        StatusHeadline(vpn, whitelistBypass)
                        Spacer(Modifier.height(6.dp))
                        PowerButton(phase = vpn.phase, accent = accent, onClick = onPress)
                        Spacer(Modifier.height(10.dp))
                        StatusDetails(
                            state = vpn,
                            accent = accent,
                            onOpenServers = { showServers = true },
                            onSwitchServer = {
                                if (allowTap()) {
                                    haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                    launchWithPermissions(PendingVpnCommand.SwitchServer)
                                }
                            },
                        )
                        AnimatedVisibility(visible = hasPendingApply) {
                            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                                Spacer(Modifier.height(6.dp))
                                Box(
                                    modifier = Modifier
                                        .clip(RoundedCornerShape(50))
                                        .background(Accent.Working.copy(alpha = 0.16f))
                                        .border(1.dp, Accent.Working.copy(alpha = 0.55f), RoundedCornerShape(50))
                                        .clickable {
                                            if (allowTap()) launchWithPermissions(PendingVpnCommand.Reconnect)
                                        }
                                        .padding(horizontal = 16.dp, vertical = 8.dp),
                                ) {
                                    Text(
                                        text = "↻ Переподключить, чтобы применить",
                                        color = Accent.Working,
                                        fontSize = 12.sp,
                                        fontWeight = FontWeight.SemiBold,
                                    )
                                }
                            }
                        }
                    }

                    Column(horizontalAlignment = Alignment.CenterHorizontally) {
                        ServersRow(
                            servers = verifiedServers,
                            scanState = scanState,
                            whitelistBypass = whitelistBypass,
                            accent = accent,
                            onClick = { showServers = true },
                        )
                        Spacer(Modifier.height(8.dp))
                        AppsRow(
                            mode = appMode,
                            effectiveCount = effectiveAppCount,
                            autoExcludeRu = autoExcludeRu,
                            accent = accent,
                            onClick = { showApps = true },
                        )
                        Spacer(Modifier.height(8.dp))
                        QuickSettingsCard(
                            whitelistBypass = whitelistBypass,
                            onWhitelistChange = { enabled ->
                                whitelistBypass = enabled
                                preferences.setWhitelistBypassEnabled(enabled)
                                MikeVpnTileService.requestUpdate(context)
                                if (scanState.isScanning && scanState.whitelistOnly != enabled) {
                                    VerifiedServerScanner.stop()
                                }
                            },
                            adBlock = adBlock,
                            onAdBlockChange = { enabled ->
                                adBlock = enabled
                                preferences.setAdBlockEnabled(enabled)
                            },
                            accent = accent,
                        )
                        Spacer(Modifier.height(10.dp))
                        Text(
                            text = "Серверы подбираются автоматически из открытого каталога сообщества. Они не принадлежат Mike VPN и не гарантируют приватность.",
                            color = Ink.Muted,
                            fontSize = 11.sp,
                            lineHeight = 14.sp,
                            textAlign = TextAlign.Center,
                        )
                        Spacer(Modifier.height(4.dp))
                        Row(
                            horizontalArrangement = Arrangement.Center,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU && !tileAdded) {
                                Text(
                                    text = "+ Кнопка в шторку",
                                    color = Accent.Whitelist.copy(alpha = 0.9f),
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.Medium,
                                    modifier = Modifier
                                        .clickable {
                                            requestAddQuickSettingsTile(context) { added ->
                                                if (added) {
                                                    preferences.setQsTileAdded(true)
                                                    tileAdded = true
                                                    Toast.makeText(context, "Кнопка добавлена в шторку", Toast.LENGTH_SHORT).show()
                                                }
                                            }
                                        }
                                        .padding(horizontal = 6.dp, vertical = 4.dp),
                                )
                                Text("·", color = Ink.Muted, fontSize = 11.sp)
                            }
                            Text(
                                text = "Открытые лицензии · v${BuildConfig.VERSION_NAME}",
                                color = Ink.Muted.copy(alpha = 0.85f),
                                fontSize = 11.sp,
                                modifier = Modifier
                                    .clickable { showLicenses = true }
                                    .padding(horizontal = 6.dp, vertical = 4.dp),
                            )
                        }
                    }
                }
            }
        }

        if (showServers) {
            VerifiedServersDialog(
                servers = verifiedServers,
                scanState = scanState,
                activeServerId = vpn.activeServerId.takeIf { vpn.phase == VpnPhase.CONNECTED },
                whitelistBypassEnabled = whitelistBypass,
                onSelect = { item ->
                    showServers = false
                    if (vpn.phase == VpnPhase.CONNECTED && vpn.activeServerId == item.id && !hasPendingApply) {
                        Toast.makeText(context, "Вы уже подключены к этому серверу", Toast.LENGTH_SHORT).show()
                    } else if (allowTap()) {
                        haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                        launchWithPermissions(PendingVpnCommand.ConnectVerified(item.id))
                    }
                },
                onStartScan = { clear ->
                    VerifiedServerScanner.start(
                        context = context,
                        clearExisting = clear,
                        whitelistOnly = whitelistBypass,
                    )
                },
                onStopScan = { VerifiedServerScanner.stop() },
                onDismiss = { showServers = false },
            )
        }
        if (showApps) {
            AppRoutingSheet(
                initialMode = appMode,
                initialSelectedPackages = selectedPackages,
                initialAutoExcludeRu = autoExcludeRu,
                initialRuOptOut = ruOptOut,
                onSave = { mode, packages, autoRu, optOut ->
                    preferences.saveAppRouting(mode, packages, autoRu, optOut)
                    appMode = mode
                    selectedPackages = packages
                    autoExcludeRu = autoRu
                    ruOptOut = optOut
                    routingSignature = preferences.appRoutingConfigSignature()
                    showApps = false
                },
                onDismiss = { showApps = false },
            )
        }
        if (showLicenses) {
            LicensesDialog(context = context, onDismiss = { showLicenses = false })
        }
    }
}

@Composable
private fun Brand(whitelistActive: Boolean) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.Center,
    ) {
        Canvas(Modifier.size(25.dp)) {
            val w = size.width
            val h = size.height
            val path = androidx.compose.ui.graphics.Path().apply {
                moveTo(w * 0.5f, 0f)
                lineTo(w * 0.95f, h * 0.17f)
                lineTo(w * 0.95f, h * 0.52f)
                cubicTo(w * 0.95f, h * 0.8f, w * 0.75f, h * 0.93f, w * 0.5f, h)
                cubicTo(w * 0.25f, h * 0.93f, w * 0.05f, h * 0.8f, w * 0.05f, h * 0.52f)
                lineTo(w * 0.05f, h * 0.17f)
                close()
            }
            drawPath(path, Brush.linearGradient(listOf(Color(0xFF7CF7D4), Color(0xFF5B8CFF))))
            drawLine(
                color = Color(0xFF0A1030),
                start = Offset(w * 0.31f, h * 0.52f),
                end = Offset(w * 0.46f, h * 0.67f),
                strokeWidth = w * 0.1f,
                cap = StrokeCap.Round,
            )
            drawLine(
                color = Color(0xFF0A1030),
                start = Offset(w * 0.46f, h * 0.67f),
                end = Offset(w * 0.71f, h * 0.38f),
                strokeWidth = w * 0.1f,
                cap = StrokeCap.Round,
            )
        }
        Spacer(Modifier.width(9.dp))
        Text("Mike VPN", color = Ink.Primary, fontSize = 20.sp, fontWeight = FontWeight.Bold, letterSpacing = 0.4.sp)
        if (whitelistActive) {
            Spacer(Modifier.width(8.dp))
            Box(
                modifier = Modifier
                    .clip(RoundedCornerShape(50))
                    .background(Accent.Whitelist.copy(alpha = 0.14f))
                    .border(0.8.dp, Accent.Whitelist.copy(alpha = 0.45f), RoundedCornerShape(50))
                    .padding(horizontal = 8.dp, vertical = 2.dp),
            ) {
                Text("RU / WL", color = Accent.Whitelist, fontSize = 10.sp, fontWeight = FontWeight.SemiBold)
            }
        }
    }
}

@Composable
private fun StatusHeadline(state: VpnUiState, whitelistBypass: Boolean) {
    val (title, subtitle) = when (state.phase) {
        VpnPhase.DISCONNECTED -> "Не защищено" to if (whitelistBypass) {
            "Включён режим обхода белых списков"
        } else {
            "Нажмите кнопку — мы подберём самый быстрый сервер"
        }
        VpnPhase.CONNECTING -> "Подключаем…" to (state.step ?: "Подготовка")
        VpnPhase.WAITING_NETWORK -> "Ждём сеть…" to (state.step ?: "Подключимся автоматически при появлении интернета")
        VpnPhase.CONNECTED -> "Вы под защитой" to if (state.activeWhitelistBypass == true) {
            "Активен обход белых списков"
        } else {
            "Трафик идёт через проверенный сервер"
        }
        VpnPhase.ERROR -> "Не получилось" to "Нажмите кнопку, чтобы попробовать снова"
    }
    Crossfade(targetState = title to subtitle, animationSpec = tween(320), label = "headline") { (t, s) ->
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Text(t, color = Ink.Primary, fontSize = 27.sp, fontWeight = FontWeight.Bold, textAlign = TextAlign.Center)
            Spacer(Modifier.height(5.dp))
            Text(s, color = Ink.Secondary, fontSize = 14.sp, textAlign = TextAlign.Center, lineHeight = 19.sp)
        }
    }
}

@Composable
private fun PowerButton(phase: VpnPhase, accent: Color, onClick: () -> Unit) {
    val transition = rememberInfiniteTransition(label = "button")
    val pulse by transition.animateFloat(
        initialValue = 0f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(
            tween(if (phase == VpnPhase.CONNECTING) 1400 else 2800, easing = LinearEasing),
            RepeatMode.Restart,
        ),
        label = "pulse",
    )
    val spin by transition.animateFloat(
        initialValue = 0f,
        targetValue = 360f,
        animationSpec = infiniteRepeatable(tween(1100, easing = LinearEasing), RepeatMode.Restart),
        label = "spin",
    )
    val scale by animateFloatAsState(
        targetValue = if (phase == VpnPhase.CONNECTED) 1.03f else 1f,
        animationSpec = spring(Spring.DampingRatioMediumBouncy, Spring.StiffnessLow),
        label = "scale",
    )
    val description = when (phase) {
        VpnPhase.CONNECTED, VpnPhase.CONNECTING, VpnPhase.WAITING_NETWORK -> "Отключить"
        VpnPhase.ERROR -> "Повторить подключение"
        VpnPhase.DISCONNECTED -> "Подключиться"
    }
    val ringsActive = phase == VpnPhase.CONNECTING || phase == VpnPhase.CONNECTED || phase == VpnPhase.WAITING_NETWORK

    Column(horizontalAlignment = Alignment.CenterHorizontally) {
        Box(
            modifier = Modifier
                .size(194.dp)
                .scale(scale)
                .semantics {
                    contentDescription = description
                    role = Role.Button
                }
                .clickable(
                    interactionSource = remember { MutableInteractionSource() },
                    indication = null,
                    onClick = onClick,
                ),
            contentAlignment = Alignment.Center,
        ) {
            Canvas(Modifier.fillMaxSize()) {
                val c = center
                val r = size.minDimension / 2f
                if (ringsActive) {
                    for (i in 0..2) {
                        val t = (pulse + i / 3f) % 1f
                        drawCircle(
                            color = accent.copy(alpha = (1f - t) * 0.32f),
                            radius = r * 0.56f + r * 0.44f * t,
                            center = c,
                            style = Stroke(width = 2.dp.toPx()),
                        )
                    }
                } else {
                    drawCircle(accent.copy(alpha = 0.10f), radius = r * 0.78f, center = c, style = Stroke(1.5.dp.toPx()))
                    drawCircle(accent.copy(alpha = 0.06f), radius = r * 0.94f, center = c, style = Stroke(1.5.dp.toPx()))
                }
                drawCircle(
                    brush = Brush.radialGradient(listOf(accent.copy(alpha = 0.44f), Color.Transparent), center = c, radius = r * 0.78f),
                    radius = r * 0.78f,
                    center = c,
                )
                val body = r * 0.5f
                drawCircle(
                    brush = Brush.verticalGradient(listOf(Color(0xFF1B2551), Color(0xFF0C1230)), startY = c.y - body, endY = c.y + body),
                    radius = body,
                    center = c,
                )
                drawCircle(accent, radius = body, center = c, style = Stroke(width = 3.dp.toPx()))
                if (phase == VpnPhase.CONNECTING) {
                    drawArc(
                        color = accent,
                        startAngle = spin,
                        sweepAngle = 110f,
                        useCenter = false,
                        topLeft = Offset(c.x - body - 9.dp.toPx(), c.y - body - 9.dp.toPx()),
                        size = Size((body + 9.dp.toPx()) * 2f, (body + 9.dp.toPx()) * 2f),
                        style = Stroke(width = 4.5.dp.toPx(), cap = StrokeCap.Round),
                    )
                }
                val ir = body * 0.42f
                val stroke = Stroke(width = body * 0.13f, cap = StrokeCap.Round)
                drawArc(
                    color = accent,
                    startAngle = -55f,
                    sweepAngle = 290f,
                    useCenter = false,
                    topLeft = Offset(c.x - ir, c.y - ir),
                    size = Size(ir * 2f, ir * 2f),
                    style = stroke,
                )
                drawLine(
                    color = accent,
                    start = Offset(c.x, c.y - ir * 1.2f),
                    end = Offset(c.x, c.y - ir * 0.1f),
                    strokeWidth = body * 0.13f,
                    cap = StrokeCap.Round,
                )
            }
        }
        Text(
            text = when (phase) {
                VpnPhase.DISCONNECTED -> "Подключиться"
                VpnPhase.CONNECTING, VpnPhase.WAITING_NETWORK -> "Отмена"
                VpnPhase.CONNECTED -> "Отключить"
                VpnPhase.ERROR -> "Повторить"
            },
            color = accent,
            fontSize = 15.sp,
            fontWeight = FontWeight.SemiBold,
            letterSpacing = 1.2.sp,
        )
    }
}

@Composable
private fun StatusDetails(
    state: VpnUiState,
    accent: Color,
    onOpenServers: () -> Unit,
    onSwitchServer: () -> Unit,
) {
    Box(modifier = Modifier.fillMaxWidth().heightIn(min = 82.dp), contentAlignment = Alignment.TopCenter) {
        when (state.phase) {
            VpnPhase.CONNECTING -> Column(horizontalAlignment = Alignment.CenterHorizontally) {
                LinearProgressIndicator(
                    modifier = Modifier.width(220.dp).height(4.dp).clip(RoundedCornerShape(50)),
                    color = accent,
                    trackColor = accent.copy(alpha = 0.16f),
                )
                Spacer(Modifier.height(10.dp))
                if (state.totalServers > 0) {
                    Text(
                        "TCP: ${state.reachableServers} · проверено: ${state.probedServers} / ${state.totalServers}",
                        color = Ink.Secondary,
                        fontSize = 13.sp,
                        textAlign = TextAlign.Center,
                    )
                }
                if (state.foundServers > 0) {
                    Spacer(Modifier.height(5.dp))
                    Text(
                        "Найдено рабочих: ${state.foundServers} · выбираем самый быстрый",
                        color = Accent.Connected,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.Medium,
                        textAlign = TextAlign.Center,
                    )
                }
            }
            VpnPhase.WAITING_NETWORK -> Column(horizontalAlignment = Alignment.CenterHorizontally) {
                LinearProgressIndicator(
                    modifier = Modifier.width(180.dp).height(4.dp).clip(RoundedCornerShape(50)),
                    color = accent,
                    trackColor = accent.copy(alpha = 0.16f),
                )
                Spacer(Modifier.height(10.dp))
                Text(
                    "Ожидаем Wi-Fi или мобильную сеть…",
                    color = Ink.Secondary,
                    fontSize = 13.sp,
                    textAlign = TextAlign.Center,
                )
            }
            VpnPhase.CONNECTED -> Column(horizontalAlignment = Alignment.CenterHorizontally) {
                ConnectionTimer(state.connectedAtMillis)
                Spacer(Modifier.height(7.dp))
                val pingColor = latencyColor(state.latencyMs)
                Row(
                    modifier = Modifier
                        .clip(RoundedCornerShape(50))
                        .border(1.dp, pingColor.copy(alpha = 0.42f), RoundedCornerShape(50))
                        .background(pingColor.copy(alpha = 0.10f), RoundedCornerShape(50))
                        .clickable(onClick = onOpenServers)
                        .padding(horizontal = 14.dp, vertical = 7.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Box(Modifier.size(7.dp).background(pingColor, CircleShape))
                    Spacer(Modifier.width(8.dp))
                    Text(
                        text = state.profileName ?: "Сервер",
                        color = Ink.Primary,
                        fontSize = 13.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    state.latencyMs?.let { ms ->
                        Spacer(Modifier.width(6.dp))
                        Text(
                            text = "· $ms мс",
                            color = pingColor,
                            fontSize = 13.sp,
                            fontWeight = FontWeight.SemiBold,
                            fontFamily = FontFamily.Monospace,
                        )
                    }
                }
                Spacer(Modifier.height(7.dp))
                Text(
                    text = "↻ Сменить сервер",
                    color = Ink.Secondary,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.Medium,
                    modifier = Modifier
                        .clip(RoundedCornerShape(50))
                        .clickable(onClick = onSwitchServer)
                        .padding(horizontal = 12.dp, vertical = 4.dp),
                )
            }
            VpnPhase.ERROR -> Text(
                state.message ?: "Попробуйте ещё раз",
                color = Accent.Error,
                fontSize = 13.sp,
                textAlign = TextAlign.Center,
                lineHeight = 18.sp,
                modifier = Modifier.padding(horizontal = 10.dp),
            )
            VpnPhase.DISCONNECTED -> Unit
        }
    }
}

@Composable
private fun ConnectionTimer(connectedAt: Long?) {
    var elapsed by remember(connectedAt) { mutableLongStateOf(0L) }
    LaunchedEffect(connectedAt) {
        while (connectedAt != null) {
            elapsed = ((System.currentTimeMillis() - connectedAt) / 1000L).coerceAtLeast(0L)
            delay(500)
        }
    }
    val h = elapsed / 3600
    val m = (elapsed % 3600) / 60
    val s = elapsed % 60
    Text(
        text = "%02d:%02d:%02d".format(h, m, s),
        color = Ink.Primary,
        fontSize = 31.sp,
        fontWeight = FontWeight.Light,
        fontFamily = FontFamily.Monospace,
        letterSpacing = 2.sp,
    )
}

@Composable
private fun ServersRow(
    servers: List<VerifiedServerItem>,
    scanState: ServerScanState,
    whitelistBypass: Boolean,
    accent: Color,
    onClick: () -> Unit,
) {
    val pool = remember(servers, whitelistBypass) {
        if (whitelistBypass) servers.filter { it.isRuWhitelist } else servers
    }
    val best = pool.firstOrNull()
    val dotColor = when {
        scanState.isScanning -> Accent.Working
        best != null -> latencyColor(best.latencyMs)
        else -> accent
    }
    val subtitle = when {
        scanState.isScanning && pool.isNotEmpty() ->
            "Поиск… найдено ${pool.size} · лучший ${best?.latencyMs} мс"
        scanState.isScanning && scanState.total > 0 ->
            "Поиск… проверено ${scanState.probed}/${scanState.total}"
        scanState.isScanning ->
            "Загружаем список серверов…"
        best != null ->
            "Проверено: ${pool.size} · лучший ${best.latencyMs} мс"
        whitelistBypass ->
            "Найти и выбрать быстрый RU / WL сервер"
        else ->
            "Найти и выбрать самый быстрый вручную"
    }

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(18.dp))
            .border(1.dp, Color.White.copy(alpha = 0.09f), RoundedCornerShape(18.dp))
            .background(Color.White.copy(alpha = 0.045f), RoundedCornerShape(18.dp))
            .clickable(onClick = onClick)
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(Modifier.size(9.dp).background(dotColor, CircleShape))
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f)) {
            Text("Рабочие серверы", color = Ink.Primary, fontSize = 15.sp, fontWeight = FontWeight.Medium)
            Text(subtitle, color = Ink.Muted, fontSize = 12.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
        Spacer(Modifier.width(8.dp))
        Box(
            modifier = Modifier
                .clip(RoundedCornerShape(50))
                .background(dotColor.copy(alpha = 0.14f))
                .border(1.dp, dotColor.copy(alpha = 0.35f), RoundedCornerShape(50))
                .padding(horizontal = 10.dp, vertical = 5.dp),
        ) {
            Text(
                text = if (pool.isNotEmpty()) "${pool.size} ▸" else "Выбрать ▸",
                color = dotColor,
                fontSize = 12.sp,
                fontWeight = FontWeight.SemiBold,
            )
        }
    }
}

@Composable
private fun AppsRow(
    mode: AppRoutingMode,
    effectiveCount: Int,
    autoExcludeRu: Boolean,
    accent: Color,
    onClick: () -> Unit,
) {
    val dotColor = when {
        mode == AppRoutingMode.ONLY_SELECTED -> Accent.Idle
        effectiveCount > 0 -> Accent.Whitelist
        else -> accent
    }
    val subtitle = when {
        mode == AppRoutingMode.ONLY_SELECTED && effectiveCount > 0 ->
            "Только выбранные ($effectiveCount) через VPN"
        mode == AppRoutingMode.ONLY_SELECTED ->
            "Выберите приложения для VPN"
        effectiveCount > 0 && autoExcludeRu ->
            "Без VPN: $effectiveCount · банки, маркет, гос"
        effectiveCount > 0 ->
            "Без VPN: $effectiveCount (ручной выбор)"
        autoExcludeRu ->
            "Автоисключение РФ-сервисов включено"
        else ->
            "Все приложения работают через VPN"
    }

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(18.dp))
            .border(1.dp, Color.White.copy(alpha = 0.09f), RoundedCornerShape(18.dp))
            .background(Color.White.copy(alpha = 0.045f), RoundedCornerShape(18.dp))
            .clickable(onClick = onClick)
            .padding(horizontal = 16.dp, vertical = 11.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(Modifier.size(9.dp).background(dotColor, CircleShape))
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f)) {
            Text("Приложения", color = Ink.Primary, fontSize = 15.sp, fontWeight = FontWeight.Medium)
            Text(subtitle, color = Ink.Muted, fontSize = 12.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
        Spacer(Modifier.width(8.dp))
        Box(
            modifier = Modifier
                .clip(RoundedCornerShape(50))
                .background(dotColor.copy(alpha = 0.14f))
                .border(1.dp, dotColor.copy(alpha = 0.35f), RoundedCornerShape(50))
                .padding(horizontal = 10.dp, vertical = 5.dp),
        ) {
            Text(
                text = if (effectiveCount > 0) "$effectiveCount ▸" else "Настроить ▸",
                color = dotColor,
                fontSize = 12.sp,
                fontWeight = FontWeight.SemiBold,
            )
        }
    }
}

@Composable
private fun QuickSettingsCard(
    whitelistBypass: Boolean,
    onWhitelistChange: (Boolean) -> Unit,
    adBlock: Boolean,
    onAdBlockChange: (Boolean) -> Unit,
    accent: Color,
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(18.dp))
            .border(1.dp, Color.White.copy(alpha = 0.08f), RoundedCornerShape(18.dp))
            .background(Color.White.copy(alpha = 0.04f), RoundedCornerShape(18.dp)),
    ) {
        SettingToggleRow(
            title = "Обход белых списков",
            subtitle = "Для жёстких ограничений мобильной сети",
            checked = whitelistBypass,
            accent = Accent.Whitelist,
            onCheckedChange = onWhitelistChange,
        )
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp)
                .height(1.dp)
                .background(Color.White.copy(alpha = 0.06f)),
        )
        SettingToggleRow(
            title = "Блокировка рекламы",
            subtitle = "Фильтр рекламы и трекеров",
            checked = adBlock,
            accent = accent,
            onCheckedChange = onAdBlockChange,
        )
    }
}

@Composable
private fun SettingToggleRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    accent: Color,
    onCheckedChange: (Boolean) -> Unit,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable { onCheckedChange(!checked) }
            .padding(horizontal = 16.dp, vertical = 9.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(Modifier.weight(1f)) {
            Text(title, color = Ink.Primary, fontSize = 14.sp, fontWeight = FontWeight.Medium)
            Text(subtitle, color = Ink.Muted, fontSize = 11.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
        Spacer(Modifier.width(8.dp))
        Switch(
            checked = checked,
            onCheckedChange = onCheckedChange,
            colors = SwitchDefaults.colors(
                checkedThumbColor = Color(0xFF071A13),
                checkedTrackColor = accent,
                uncheckedThumbColor = Ink.Secondary,
                uncheckedTrackColor = Color.White.copy(alpha = 0.08f),
                uncheckedBorderColor = Color.White.copy(alpha = 0.16f),
            ),
        )
    }
}

private fun startServiceAction(context: Context, action: String) {
    ContextCompat.startForegroundService(
        context,
        Intent(context, MikeVpnService::class.java).setAction(action),
    )
}

private fun startConnectVerified(context: Context, serverId: String) {
    ContextCompat.startForegroundService(
        context,
        Intent(context, MikeVpnService::class.java)
            .setAction(MikeVpnService.ACTION_CONNECT_VERIFIED)
            .putExtra(MikeVpnService.EXTRA_SERVER_ID, serverId),
    )
}

private fun requestAddQuickSettingsTile(context: Context, onResult: (added: Boolean) -> Unit) {
    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return
    val manager = runCatching { context.getSystemService(StatusBarManager::class.java) }.getOrNull() ?: return
    runCatching {
        manager.requestAddTileService(
            ComponentName(context, MikeVpnTileService::class.java),
            context.getString(R.string.app_name),
            Icon.createWithResource(context, R.drawable.ic_vpn_status),
            ContextCompat.getMainExecutor(context),
        ) { resultCode ->
            val added = resultCode == StatusBarManager.TILE_ADD_REQUEST_RESULT_TILE_ADDED ||
                resultCode == StatusBarManager.TILE_ADD_REQUEST_RESULT_TILE_ALREADY_ADDED
            onResult(added)
        }
    }
}
