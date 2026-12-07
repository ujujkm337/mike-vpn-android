package com.mikevpn.client

import android.content.Context
import android.content.Intent
import android.util.LruCache
import androidx.compose.foundation.Image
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
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.core.graphics.drawable.toBitmap
import com.mikevpn.client.policy.AppRoutingMode
import com.mikevpn.client.policy.RussianAppBypassPresets
import com.mikevpn.client.policy.RussianAppCategory
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

internal data class InstalledAppItem(
    val packageName: String,
    val label: String,
    val ruCategory: RussianAppCategory?,
)

private enum class AppListFilter { ALL, CHECKED, RUSSIAN }

private object AppIconCache {
    private val cache = LruCache<String, ImageBitmap>(128)

    fun get(packageName: String): ImageBitmap? = synchronized(cache) { cache.get(packageName) }

    fun put(packageName: String, bitmap: ImageBitmap) {
        synchronized(cache) { cache.put(packageName, bitmap) }
    }
}

/** Fast, icon-free query of all launchable packages installed on the device (excluding Mike VPN). */
@Suppress("DEPRECATION")
internal fun loadInstalledLaunchablePackages(context: Context): Set<String> {
    val intent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
    val pm = context.packageManager
    val self = context.packageName
    return runCatching {
        pm.queryIntentActivities(intent, 0)
            .mapNotNull { it.activityInfo?.packageName }
            .filterTo(LinkedHashSet()) { it.isNotBlank() && it != self }
    }.getOrDefault(emptySet())
}

/** Loads all launchable apps with display names and Russian preset categories (call off main thread). */
@Suppress("DEPRECATION")
internal fun loadInstalledLaunchableApps(context: Context): List<InstalledAppItem> {
    val intent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
    val pm = context.packageManager
    val self = context.packageName
    return runCatching {
        pm.queryIntentActivities(intent, 0)
            .mapNotNull { info ->
                val pkg = info.activityInfo?.packageName ?: return@mapNotNull null
                if (pkg.isBlank() || pkg == self) return@mapNotNull null
                val label = runCatching { info.loadLabel(pm).toString().trim() }
                    .getOrNull()
                    ?.takeIf(String::isNotEmpty)
                    ?: pkg
                InstalledAppItem(
                    packageName = pkg,
                    label = label,
                    ruCategory = RussianAppBypassPresets.categoryOf(pkg),
                )
            }
            .distinctBy { it.packageName }
            .sortedBy { it.label.lowercase() }
    }.getOrDefault(emptyList())
}

/**
 * Clean, user-friendly per-app split-tunneling picker.
 *
 * Keeps the two Android VpnService modes separate so switching tabs never accidentally turns
 * excluded Russian banks into an "only VPN" list, and keeps rows anchored while toggling so
 * items never jump out from under the user's finger.
 */
@Composable
internal fun AppRoutingSheet(
    initialMode: AppRoutingMode,
    initialSelectedPackages: Set<String>,
    initialAutoExcludeRu: Boolean,
    initialRuOptOut: Set<String>,
    showPackageNames: Boolean = false,
    onSave: (
        mode: AppRoutingMode,
        manualSelected: Set<String>,
        autoExcludeRu: Boolean,
        ruOptOut: Set<String>,
    ) -> Unit,
    onDismiss: () -> Unit,
) {
    val context = LocalContext.current
    var mode by remember { mutableStateOf(initialMode) }
    var autoExcludeRu by remember { mutableStateOf(initialAutoExcludeRu) }
    var manualBypass by remember {
        mutableStateOf(if (initialMode == AppRoutingMode.ALL_EXCEPT_SELECTED) initialSelectedPackages else emptySet())
    }
    var manualOnlyVpn by remember {
        mutableStateOf(if (initialMode == AppRoutingMode.ONLY_SELECTED) initialSelectedPackages else emptySet())
    }
    var ruOptOut by remember { mutableStateOf(initialRuOptOut) }
    var query by remember { mutableStateOf("") }
    var filter by remember(mode) { mutableStateOf(AppListFilter.ALL) }
    var apps by remember { mutableStateOf<List<InstalledAppItem>>(emptyList()) }
    var loading by remember { mutableStateOf(true) }
    // Snapshot of checked packages used purely for sorting so tapping a checkbox won't jump the row.
    var sortAnchorChecked by remember { mutableStateOf<Set<String>>(emptySet()) }

    fun effectiveChecked(
        targetMode: AppRoutingMode = mode,
        appList: List<InstalledAppItem> = apps,
        autoRu: Boolean = autoExcludeRu,
        bypass: Set<String> = manualBypass,
        onlyVpn: Set<String> = manualOnlyVpn,
        optOut: Set<String> = ruOptOut,
    ): Set<String> = when (targetMode) {
        AppRoutingMode.ALL_EXCEPT_SELECTED -> RussianAppBypassPresets.resolveEffectivePackages(
            mode = AppRoutingMode.ALL_EXCEPT_SELECTED,
            manualSelected = bypass,
            autoExcludeRussianApps = autoRu,
            russianPresetOptOut = optOut,
            installedPackages = appList.map { it.packageName },
        )
        AppRoutingMode.ONLY_SELECTED -> onlyVpn
    }

    LaunchedEffect(Unit) {
        val loaded = withContext(Dispatchers.IO) { loadInstalledLaunchableApps(context) }
        apps = loaded
        sortAnchorChecked = effectiveChecked(appList = loaded)
        loading = false
    }

    val checkedNow = remember(mode, apps, autoExcludeRu, manualBypass, manualOnlyVpn, ruOptOut) {
        effectiveChecked()
    }
    val installedPkgSet = remember(apps) { apps.mapTo(HashSet()) { it.packageName } }
    val russianAppsCount = remember(apps) { apps.count { it.ruCategory != null } }
    val checkedInstalledCount = remember(checkedNow, installedPkgSet) {
        checkedNow.count { it in installedPkgSet }
    }
    val hasInstalledOptOut = remember(apps, ruOptOut) {
        apps.any { it.ruCategory != null && it.packageName in ruOptOut }
    }

    val visibleApps = remember(apps, query, filter, sortAnchorChecked, checkedNow) {
        val q = query.trim().lowercase()
        apps.asSequence()
            .filter { item ->
                when (filter) {
                    AppListFilter.ALL -> true
                    AppListFilter.CHECKED -> item.packageName in checkedNow || item.packageName in sortAnchorChecked
                    AppListFilter.RUSSIAN -> item.ruCategory != null
                }
            }
            .filter { item ->
                q.isEmpty() ||
                    item.label.lowercase().contains(q) ||
                    (item.ruCategory?.badgeRu?.lowercase()?.contains(q) == true) ||
                    (showPackageNames && item.packageName.lowercase().contains(q))
            }
            .sortedWith(
                compareByDescending<InstalledAppItem> { it.packageName in sortAnchorChecked }
                    .thenBy { it.label.lowercase() },
            )
            .toList()
    }

    val canSave = !loading && (mode == AppRoutingMode.ALL_EXCEPT_SELECTED || manualOnlyVpn.any { it in installedPkgSet })

    fun toggleApp(item: InstalledAppItem) {
        val pkg = item.packageName
        if (mode == AppRoutingMode.ONLY_SELECTED) {
            manualOnlyVpn = if (pkg in manualOnlyVpn) manualOnlyVpn - pkg else manualOnlyVpn + pkg
        } else {
            val isRu = item.ruCategory != null
            val currentlyChecked = pkg in checkedNow
            if (isRu && autoExcludeRu) {
                if (currentlyChecked) {
                    manualBypass = manualBypass - pkg
                    ruOptOut = ruOptOut + pkg
                } else {
                    ruOptOut = ruOptOut - pkg
                }
            } else {
                manualBypass = if (currentlyChecked) manualBypass - pkg else manualBypass + pkg
            }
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
                .padding(horizontal = 14.dp, vertical = 20.dp),
            contentAlignment = Alignment.BottomCenter,
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .widthIn(max = 520.dp)
                    .fillMaxHeight(0.89f)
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
                // Header
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(Modifier.weight(1f)) {
                        Text(
                            text = "Приложения",
                            color = Color(0xFFEEF2FF),
                            fontSize = 19.sp,
                            fontWeight = FontWeight.Bold,
                        )
                        Spacer(Modifier.height(2.dp))
                        Text(
                            text = if (mode == AppRoutingMode.ALL_EXCEPT_SELECTED) {
                                "Отмеченные работают напрямую (без VPN)"
                            } else {
                                "Только отмеченные работают через VPN"
                            },
                            color = Color(0xFF98A4CB),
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

                Spacer(Modifier.height(12.dp))

                // Mode switcher
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(14.dp))
                        .background(Color.White.copy(alpha = 0.05f))
                        .border(1.dp, Color.White.copy(alpha = 0.09f), RoundedCornerShape(14.dp))
                        .padding(3.dp),
                    horizontalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    ModeSegment(
                        label = "Все, кроме…",
                        selected = mode == AppRoutingMode.ALL_EXCEPT_SELECTED,
                        accent = Color(0xFF7CF7D4),
                        modifier = Modifier.weight(1f),
                        onClick = {
                            if (mode != AppRoutingMode.ALL_EXCEPT_SELECTED) {
                                mode = AppRoutingMode.ALL_EXCEPT_SELECTED
                                sortAnchorChecked = effectiveChecked(targetMode = AppRoutingMode.ALL_EXCEPT_SELECTED)
                            }
                        },
                    )
                    ModeSegment(
                        label = "Только выбранные",
                        selected = mode == AppRoutingMode.ONLY_SELECTED,
                        accent = Color(0xFF8C9BFF),
                        modifier = Modifier.weight(1f),
                        onClick = {
                            if (mode != AppRoutingMode.ONLY_SELECTED) {
                                mode = AppRoutingMode.ONLY_SELECTED
                                sortAnchorChecked = effectiveChecked(targetMode = AppRoutingMode.ONLY_SELECTED)
                            }
                        },
                    )
                }

                // Auto-exclude Russian apps switch (only in ALL_EXCEPT_SELECTED mode)
                if (mode == AppRoutingMode.ALL_EXCEPT_SELECTED) {
                    Spacer(Modifier.height(10.dp))
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(14.dp))
                            .background(Color(0xFF7CF7D4).copy(alpha = if (autoExcludeRu) 0.09f else 0.03f))
                            .border(
                                1.dp,
                                if (autoExcludeRu) Color(0xFF7CF7D4).copy(alpha = 0.35f) else Color.White.copy(alpha = 0.08f),
                                RoundedCornerShape(14.dp),
                            )
                            .clickable {
                                val next = !autoExcludeRu
                                autoExcludeRu = next
                                sortAnchorChecked = effectiveChecked(autoRu = next)
                            }
                            .padding(horizontal = 12.dp, vertical = 7.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(Modifier.weight(1f)) {
                            Text(
                                text = "Авто: банки, маркетплейсы, гос",
                                color = Color(0xFFEEF2FF),
                                fontSize = 13.sp,
                                fontWeight = FontWeight.Medium,
                            )
                            val sub = when {
                                loading -> "Ищем установленные РФ-приложения…"
                                autoExcludeRu && russianAppsCount > 0 ->
                                    "Найдено: $russianAppsCount · новые добавятся сами"
                                autoExcludeRu ->
                                    "Новые РФ-приложения добавятся сами"
                                else ->
                                    "Отключено · только ручной выбор"
                            }
                            Text(sub, color = Color(0xFF98A4CB), fontSize = 11.sp)
                            if (autoExcludeRu && hasInstalledOptOut) {
                                Spacer(Modifier.height(2.dp))
                                Text(
                                    text = "↻ Вернуть все РФ-приложения",
                                    color = Color(0xFF7CF7D4),
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    modifier = Modifier.clickable {
                                        ruOptOut = emptySet()
                                        sortAnchorChecked = effectiveChecked(optOut = emptySet())
                                    },
                                )
                            }
                        }
                        Spacer(Modifier.width(8.dp))
                        Switch(
                            checked = autoExcludeRu,
                            onCheckedChange = { next ->
                                autoExcludeRu = next
                                sortAnchorChecked = effectiveChecked(autoRu = next)
                            },
                            colors = SwitchDefaults.colors(
                                checkedThumbColor = Color(0xFF061A13),
                                checkedTrackColor = Color(0xFF7CF7D4),
                                uncheckedThumbColor = Color(0xFF98A4CB),
                                uncheckedTrackColor = Color.White.copy(alpha = 0.08f),
                                uncheckedBorderColor = Color.White.copy(alpha = 0.16f),
                            ),
                        )
                    }
                }

                Spacer(Modifier.height(10.dp))

                // Search bar
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(12.dp))
                        .background(Color.White.copy(alpha = 0.055f))
                        .border(1.dp, Color.White.copy(alpha = 0.09f), RoundedCornerShape(12.dp))
                        .padding(horizontal = 12.dp, vertical = 9.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text("⌕", color = Color(0xFF68749B), fontSize = 16.sp)
                    Spacer(Modifier.width(8.dp))
                    Box(Modifier.weight(1f), contentAlignment = Alignment.CenterStart) {
                        if (query.isEmpty()) {
                            Text("Поиск приложения…", color = Color(0xFF68749B), fontSize = 13.sp)
                        }
                        BasicTextField(
                            value = query,
                            onValueChange = { query = it },
                            singleLine = true,
                            textStyle = TextStyle(color = Color(0xFFEEF2FF), fontSize = 13.sp),
                            cursorBrush = SolidColor(Color(0xFF7CF7D4)),
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                    if (query.isNotEmpty()) {
                        Text(
                            text = "✕",
                            color = Color(0xFF98A4CB),
                            fontSize = 13.sp,
                            modifier = Modifier
                                .clickable { query = "" }
                                .padding(horizontal = 4.dp),
                        )
                    }
                }

                // Filter chips
                if (!loading && apps.isNotEmpty()) {
                    Spacer(Modifier.height(9.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(7.dp),
                    ) {
                        AppFilterChip(
                            label = "Все (${apps.size})",
                            selected = filter == AppListFilter.ALL,
                            onClick = {
                                filter = AppListFilter.ALL
                                sortAnchorChecked = checkedNow
                            },
                        )
                        AppFilterChip(
                            label = if (mode == AppRoutingMode.ALL_EXCEPT_SELECTED) {
                                "Без VPN ($checkedInstalledCount)"
                            } else {
                                "В VPN ($checkedInstalledCount)"
                            },
                            selected = filter == AppListFilter.CHECKED,
                            onClick = {
                                filter = AppListFilter.CHECKED
                                sortAnchorChecked = checkedNow
                            },
                        )
                        if (mode == AppRoutingMode.ALL_EXCEPT_SELECTED && russianAppsCount > 0) {
                            AppFilterChip(
                                label = "РФ ($russianAppsCount)",
                                selected = filter == AppListFilter.RUSSIAN,
                                onClick = {
                                    filter = AppListFilter.RUSSIAN
                                    sortAnchorChecked = checkedNow
                                },
                            )
                        }
                    }
                }

                Spacer(Modifier.height(10.dp))
                Box(
                    Modifier
                        .fillMaxWidth()
                        .height(1.dp)
                        .background(Color.White.copy(alpha = 0.08f)),
                )

                // App list
                when {
                    loading -> Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .weight(1f),
                        contentAlignment = Alignment.Center,
                    ) {
                        Column(horizontalAlignment = Alignment.CenterHorizontally) {
                            CircularProgressIndicator(color = Color(0xFF7CF7D4), strokeWidth = 2.5.dp)
                            Spacer(Modifier.height(10.dp))
                            Text("Загружаем список приложений…", color = Color(0xFF98A4CB), fontSize = 13.sp)
                        }
                    }
                    visibleApps.isEmpty() -> Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .weight(1f)
                            .padding(horizontal = 16.dp),
                        contentAlignment = Alignment.Center,
                    ) {
                        Text(
                            text = if (query.isNotBlank()) {
                                "Ничего не найдено по запросу «${query.trim()}»"
                            } else {
                                "В этом списке пока пусто"
                            },
                            color = Color(0xFF98A4CB),
                            fontSize = 13.sp,
                            textAlign = TextAlign.Center,
                        )
                    }
                    else -> LazyColumn(
                        modifier = Modifier
                            .fillMaxWidth()
                            .weight(1f),
                        contentPadding = PaddingValues(vertical = 8.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        items(visibleApps, key = { it.packageName }) { item ->
                            val isChecked = item.packageName in checkedNow
                            val isAuto = mode == AppRoutingMode.ALL_EXCEPT_SELECTED &&
                                autoExcludeRu &&
                                item.ruCategory != null &&
                                isChecked
                            AppChoiceRow(
                                item = item,
                                mode = mode,
                                checked = isChecked,
                                isAutoRu = isAuto,
                                showPackageName = showPackageNames,
                                onClick = { toggleApp(item) },
                            )
                        }
                    }
                }

                Spacer(Modifier.height(8.dp))

                // Footer save button
                val saveAccent = if (mode == AppRoutingMode.ALL_EXCEPT_SELECTED) Color(0xFF3DF2B0) else Color(0xFF8C9BFF)
                val saveBg = if (canSave) saveAccent else Color.White.copy(alpha = 0.08f)
                val saveInk = if (canSave) Color(0xFF061A13) else Color(0xFF68749B)
                val saveLabel = when {
                    !canSave && mode == AppRoutingMode.ONLY_SELECTED -> "Выберите хотя бы одно приложение"
                    mode == AppRoutingMode.ALL_EXCEPT_SELECTED && checkedInstalledCount > 0 ->
                        "Сохранить · без VPN: $checkedInstalledCount"
                    mode == AppRoutingMode.ALL_EXCEPT_SELECTED ->
                        "Сохранить · все через VPN"
                    else ->
                        "Сохранить · в VPN: $checkedInstalledCount"
                }
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(14.dp))
                        .background(saveBg)
                        .clickable(enabled = canSave) {
                            val selectedToSave = if (mode == AppRoutingMode.ALL_EXCEPT_SELECTED) {
                                // Keep manual non-auto entries (and uninstalled entries the user picked earlier).
                                manualBypass.filterNot { pkg ->
                                    autoExcludeRu && RussianAppBypassPresets.isAutoExcluded(pkg)
                                }.toSet()
                            } else {
                                manualOnlyVpn
                            }
                            onSave(mode, selectedToSave, autoExcludeRu, ruOptOut)
                        }
                        .padding(vertical = 12.dp),
                    contentAlignment = Alignment.Center,
                ) {
                    Text(saveLabel, color = saveInk, fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
                }
            }
        }
    }
}

@Composable
private fun AppChoiceRow(
    item: InstalledAppItem,
    mode: AppRoutingMode,
    checked: Boolean,
    isAutoRu: Boolean,
    showPackageName: Boolean,
    onClick: () -> Unit,
) {
    val activeAccent = if (mode == AppRoutingMode.ALL_EXCEPT_SELECTED) Color(0xFF7CF7D4) else Color(0xFF3DF2B0)
    val bgColor = if (checked) activeAccent.copy(alpha = 0.09f) else Color.White.copy(alpha = 0.03f)
    val borderColor = if (checked) activeAccent.copy(alpha = 0.35f) else Color.White.copy(alpha = 0.07f)

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(14.dp))
            .background(bgColor)
            .border(1.dp, borderColor, RoundedCornerShape(14.dp))
            .clickable(onClick = onClick)
            .padding(horizontal = 11.dp, vertical = 9.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        AppIconThumb(packageName = item.packageName, label = item.label)
        Spacer(Modifier.width(10.dp))
        Column(Modifier.weight(1f)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    text = item.label,
                    color = Color(0xFFEEF2FF),
                    fontSize = 13.sp,
                    fontWeight = FontWeight.Medium,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f, fill = false),
                )
                item.ruCategory?.let { cat ->
                    Spacer(Modifier.width(6.dp))
                    CategoryBadge(cat, autoMarked = isAutoRu)
                }
            }
            if (showPackageName) {
                Text(
                    text = item.packageName,
                    color = Color(0xFF68749B),
                    fontSize = 10.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            } else {
                val hint = when {
                    mode == AppRoutingMode.ALL_EXCEPT_SELECTED && checked -> "Напрямую (без VPN)"
                    mode == AppRoutingMode.ALL_EXCEPT_SELECTED -> "Через VPN"
                    checked -> "Через VPN"
                    else -> "Напрямую (без VPN)"
                }
                Text(
                    text = hint,
                    color = if (checked) activeAccent.copy(alpha = 0.85f) else Color(0xFF68749B),
                    fontSize = 11.sp,
                )
            }
        }
        Spacer(Modifier.width(8.dp))
        Box(
            modifier = Modifier
                .size(24.dp)
                .clip(RoundedCornerShape(7.dp))
                .background(if (checked) activeAccent else Color.Transparent)
                .border(
                    width = 1.5.dp,
                    color = if (checked) activeAccent else Color.White.copy(alpha = 0.28f),
                    shape = RoundedCornerShape(7.dp),
                ),
            contentAlignment = Alignment.Center,
        ) {
            if (checked) {
                Text("✓", color = Color(0xFF061A13), fontSize = 13.sp, fontWeight = FontWeight.Bold)
            }
        }
    }
}

@Composable
private fun AppIconThumb(packageName: String, label: String) {
    val context = LocalContext.current
    val bitmap by produceState<ImageBitmap?>(initialValue = AppIconCache.get(packageName), packageName) {
        if (value == null) {
            val loaded = withContext(Dispatchers.IO) {
                runCatching {
                    val drawable = context.packageManager.getApplicationIcon(packageName)
                    drawable.toBitmap(width = 72, height = 72).asImageBitmap()
                }.getOrNull()
            }
            if (loaded != null) {
                AppIconCache.put(packageName, loaded)
                value = loaded
            }
        }
    }

    if (bitmap != null) {
        Image(
            bitmap = bitmap!!,
            contentDescription = null,
            modifier = Modifier
                .size(34.dp)
                .clip(RoundedCornerShape(9.dp)),
        )
    } else {
        Box(
            modifier = Modifier
                .size(34.dp)
                .clip(RoundedCornerShape(9.dp))
                .background(Color.White.copy(alpha = 0.08f)),
            contentAlignment = Alignment.Center,
        ) {
            Text(
                text = label.firstOrNull()?.uppercaseChar()?.toString() ?: "?",
                color = Color(0xFF98A4CB),
                fontSize = 14.sp,
                fontWeight = FontWeight.SemiBold,
            )
        }
    }
}

@Composable
private fun CategoryBadge(category: RussianAppCategory, autoMarked: Boolean) {
    val color = when (category) {
        RussianAppCategory.BANK -> Color(0xFF7CF7D4)
        RussianAppCategory.GOV -> Color(0xFF8C9BFF)
        RussianAppCategory.MARKET -> Color(0xFFFFC857)
        RussianAppCategory.SERVICE -> Color(0xFF98A4CB)
    }
    Box(
        modifier = Modifier
            .clip(RoundedCornerShape(5.dp))
            .background(color.copy(alpha = 0.13f))
            .border(0.75.dp, color.copy(alpha = if (autoMarked) 0.45f else 0.22f), RoundedCornerShape(5.dp))
            .padding(horizontal = 5.dp, vertical = 1.dp),
    ) {
        Text(
            text = category.badgeRu,
            color = color,
            fontSize = 9.sp,
            fontWeight = FontWeight.SemiBold,
        )
    }
}

@Composable
private fun ModeSegment(
    label: String,
    selected: Boolean,
    accent: Color,
    modifier: Modifier = Modifier,
    onClick: () -> Unit,
) {
    Box(
        modifier = modifier
            .clip(RoundedCornerShape(11.dp))
            .background(if (selected) accent.copy(alpha = 0.19f) else Color.Transparent)
            .border(
                width = if (selected) 1.dp else 0.dp,
                color = if (selected) accent.copy(alpha = 0.55f) else Color.Transparent,
                shape = RoundedCornerShape(11.dp),
            )
            .clickable(onClick = onClick)
            .padding(vertical = 8.dp, horizontal = 6.dp),
        contentAlignment = Alignment.Center,
    ) {
        Text(
            text = label,
            color = if (selected) Color(0xFFEEF2FF) else Color(0xFF98A4CB),
            fontSize = 12.sp,
            fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

@Composable
private fun AppFilterChip(label: String, selected: Boolean, onClick: () -> Unit) {
    val bg = if (selected) Color(0xFF8C9BFF).copy(alpha = 0.22f) else Color.White.copy(alpha = 0.05f)
    val border = if (selected) Color(0xFF8C9BFF).copy(alpha = 0.65f) else Color.White.copy(alpha = 0.10f)
    val ink = if (selected) Color(0xFFEEF2FF) else Color(0xFF98A4CB)
    Box(
        modifier = Modifier
            .clip(RoundedCornerShape(50))
            .background(bg)
            .border(1.dp, border, RoundedCornerShape(50))
            .clickable(onClick = onClick)
            .padding(horizontal = 11.dp, vertical = 5.dp),
    ) {
        Text(
            text = label,
            color = ink,
            fontSize = 11.sp,
            fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal,
            maxLines = 1,
        )
    }
}
