package com.mikevpn.client.autoconnect

import android.content.Context
import com.mikevpn.client.profile.VlessProfile
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger

/** Safe UI descriptor for a server that passed real HTTPS verification on this phone. */
internal data class VerifiedServerItem(
    val id: String,
    val label: String,
    val securityLabel: String,
    val transportLabel: String,
    val isRuWhitelist: Boolean,
    val latencyMs: Long,
    val verifiedAtMillis: Long,
)

internal data class ServerScanState(
    val isScanning: Boolean = false,
    val whitelistOnly: Boolean = false,
    val step: String = "",
    val reachable: Int = 0,
    val probed: Int = 0,
    val total: Int = 0,
    val foundCount: Int = 0,
    val error: String? = null,
)

/**
 * In-memory store of servers verified locally on this phone during the current process lifetime.
 * Keeps raw VLESS profiles private inside the process and publishes only sanitized UI items
 * (opaque SHA-256 id, clean Russian country/city label without spam or IPs, protocol tags and
 * measured HTTPS latency). Also keeps a short-lived failure blacklist so dead nodes are not
 * immediately retried during quick reconnects or server switching.
 */
internal object VerifiedServerStore {
    private const val MAX_ITEMS = 50
    private const val FRESH_WINDOW_MS = 20L * 60L * 1_000L
    private const val FAILED_TTL_MS = 5L * 60L * 1_000L
    private const val REGIONAL_A = 0x1F1E6
    private const val REGIONAL_Z = 0x1F1FF

    private val urlPattern = Regex("https?://\\S+|t\\.me/\\S+", RegexOption.IGNORE_CASE)
    private val handlePattern = Regex("@[A-Za-z0-9_]{2,}")
    private val bracketTagPattern = Regex("\\[[^\\]]{1,24}\\]")
    private val ipPortPattern = Regex("^\\[?[0-9a-fA-F:.]+\\]?(?::\\d+)?$")
    private val scraperHashPattern = Regex("^\\d?[A-Za-z]{2,12}-[0-9a-fA-F]{6,}$")
    private val multiSpacePattern = Regex("\\s{2,}")

    private val countryNamesRu: Map<String, String> = mapOf(
        "DE" to "Германия", "FI" to "Финляндия", "NL" to "Нидерланды", "RU" to "Россия",
        "US" to "США", "SE" to "Швеция", "PL" to "Польша", "GB" to "Великобритания",
        "UK" to "Великобритания", "FR" to "Франция", "CZ" to "Чехия", "CH" to "Швейцария",
        "AT" to "Австрия", "IT" to "Италия", "ES" to "Испания", "TR" to "Турция",
        "KZ" to "Казахстан", "EE" to "Эстония", "LV" to "Латвия", "LT" to "Литва",
        "NO" to "Норвегия", "DK" to "Дания", "BE" to "Бельгия", "IE" to "Ирландия",
        "BG" to "Болгария", "RO" to "Румыния", "HU" to "Венгрия", "SK" to "Словакия",
        "MD" to "Молдова", "GE" to "Грузия", "AM" to "Армения", "BY" to "Беларусь",
        "UA" to "Украина", "CA" to "Канада", "JP" to "Япония", "SG" to "Сингапур",
        "HK" to "Гонконг", "KR" to "Южная Корея", "AE" to "ОАЭ", "IL" to "Израиль",
        "AU" to "Австралия", "BR" to "Бразилия", "IN" to "Индия", "PT" to "Португалия",
        "GR" to "Греция", "RS" to "Сербия", "HR" to "Хорватия", "LU" to "Люксембург",
        "IS" to "Исландия", "CY" to "Кипр", "SC" to "Сейшелы", "TW" to "Тайвань",
        "VN" to "Вьетнам", "TH" to "Таиланд", "ID" to "Индонезия", "MY" to "Малайзия",
        "MX" to "Мексика", "AR" to "Аргентина", "AL" to "Албания", "SI" to "Словения",
        "UZ" to "Узбекистан", "AZ" to "Азербайджан", "KG" to "Киргизия", "ZA" to "ЮАР",
    )

    private val countryKeywords: List<Pair<Regex, Pair<String, String>>> = listOf(
        Regex("\\b(germany|deutschland|германи\\w*|франкфурт|frankfurt|falkenstein|nuremberg|berlin|munich)\\b", RegexOption.IGNORE_CASE) to ("DE" to "Германия"),
        Regex("\\b(finland|финлянди\\w*|helsinki|хельсинки)\\b", RegexOption.IGNORE_CASE) to ("FI" to "Финляндия"),
        Regex("\\b(netherlands|holland|нидерланд\\w*|голланди\\w*|amsterdam|амстердам)\\b", RegexOption.IGNORE_CASE) to ("NL" to "Нидерланды"),
        Regex("\\b(russia|росси\\w*|москв\\w*|moscow|питер|яндекс|yandex|selectel|sber|вк|мтс)\\b", RegexOption.IGNORE_CASE) to ("RU" to "Россия"),
        Regex("\\b(united\\s+states|usa|сша|америк\\w*|new\\s+york|dallas|los\\s+angeles|seattle|miami|ashburn|chicago)\\b", RegexOption.IGNORE_CASE) to ("US" to "США"),
        Regex("\\b(sweden|швеци\\w*|stockholm|стокгольм)\\b", RegexOption.IGNORE_CASE) to ("SE" to "Швеция"),
        Regex("\\b(poland|польш\\w*|warsaw|варшав\\w*)\\b", RegexOption.IGNORE_CASE) to ("PL" to "Польша"),
        Regex("\\b(united\\s+kingdom|britain|england|великобритани\\w*|англи\\w*|london|лондон)\\b", RegexOption.IGNORE_CASE) to ("GB" to "Великобритания"),
        Regex("\\b(france|франци\\w*|paris|париж)\\b", RegexOption.IGNORE_CASE) to ("FR" to "Франция"),
        Regex("\\b(czech\\w*|чехи\\w*|prague|праг\\w*)\\b", RegexOption.IGNORE_CASE) to ("CZ" to "Чехия"),
        Regex("\\b(switzerland|швейцари\\w*|zurich|цюрих)\\b", RegexOption.IGNORE_CASE) to ("CH" to "Швейцария"),
        Regex("\\b(austria|австри\\w*|vienna|вена)\\b", RegexOption.IGNORE_CASE) to ("AT" to "Австрия"),
        Regex("\\b(italy|итали\\w*|milan|милан|rome)\\b", RegexOption.IGNORE_CASE) to ("IT" to "Италия"),
        Regex("\\b(spain|испани\\w*|madrid|мадрид|barcelona)\\b", RegexOption.IGNORE_CASE) to ("ES" to "Испания"),
        Regex("\\b(turkey|turkiye|турци\\w*|istanbul|стамбул)\\b", RegexOption.IGNORE_CASE) to ("TR" to "Турция"),
        Regex("\\b(kazakhstan|казахстан\\w*|almaty|astana)\\b", RegexOption.IGNORE_CASE) to ("KZ" to "Казахстан"),
        Regex("\\b(estonia|эстони\\w*|tallinn|таллин\\w*)\\b", RegexOption.IGNORE_CASE) to ("EE" to "Эстония"),
        Regex("\\b(latvia|латви\\w*|riga|рига)\\b", RegexOption.IGNORE_CASE) to ("LV" to "Латвия"),
        Regex("\\b(lithuania|литв\\w*|vilnius|вильнюс)\\b", RegexOption.IGNORE_CASE) to ("LT" to "Литва"),
        Regex("\\b(norway|норвеги\\w*|oslo|осло)\\b", RegexOption.IGNORE_CASE) to ("NO" to "Норвегия"),
        Regex("\\b(japan|япони\\w*|tokyo|токио|osaka)\\b", RegexOption.IGNORE_CASE) to ("JP" to "Япония"),
        Regex("\\b(singapore|сингапур\\w*)\\b", RegexOption.IGNORE_CASE) to ("SG" to "Сингапур"),
        Regex("\\b(hong\\s*kong|гонконг\\w*)\\b", RegexOption.IGNORE_CASE) to ("HK" to "Гонконг"),
        Regex("\\b(canada|канад\\w*|toronto|montreal)\\b", RegexOption.IGNORE_CASE) to ("CA" to "Канада"),
        Regex("\\b(korea|коре\\w*|seoul|сеул)\\b", RegexOption.IGNORE_CASE) to ("KR" to "Южная Корея"),
        Regex("\\b(emirates|uae|dubai|оаэ|дубай)\\b", RegexOption.IGNORE_CASE) to ("AE" to "ОАЭ"),
        Regex("\\b(bulgaria|болгари\\w*|sofia|софия)\\b", RegexOption.IGNORE_CASE) to ("BG" to "Болгария"),
        Regex("\\b(romania|румыни\\w*|bucharest)\\b", RegexOption.IGNORE_CASE) to ("RO" to "Румыния"),
        Regex("\\b(hungary|венгри\\w*|budapest)\\b", RegexOption.IGNORE_CASE) to ("HU" to "Венгрия"),
        Regex("\\b(ireland|ирланди\\w*|dublin)\\b", RegexOption.IGNORE_CASE) to ("IE" to "Ирландия"),
        Regex("\\b(denmark|дани\\w*|copenhagen)\\b", RegexOption.IGNORE_CASE) to ("DK" to "Дания"),
        Regex("\\b(belgium|бельги\\w*|brussels)\\b", RegexOption.IGNORE_CASE) to ("BE" to "Бельгия"),
    )

    private val cityKeywords: List<Pair<Regex, String>> = listOf(
        Regex("\\b(frankfurt|франкфурт)\\b", RegexOption.IGNORE_CASE) to "Франкфурт",
        Regex("\\b(falkenstein|фалькенштейн)\\b", RegexOption.IGNORE_CASE) to "Фалькенштейн",
        Regex("\\b(nuremberg|нюрнберг)\\b", RegexOption.IGNORE_CASE) to "Нюрнберг",
        Regex("\\b(berlin|берлин)\\b", RegexOption.IGNORE_CASE) to "Берлин",
        Regex("\\b(munich|мюнхен)\\b", RegexOption.IGNORE_CASE) to "Мюнхен",
        Regex("\\b(amsterdam|амстердам)\\b", RegexOption.IGNORE_CASE) to "Амстердам",
        Regex("\\b(helsinki|хельсинки)\\b", RegexOption.IGNORE_CASE) to "Хельсинки",
        Regex("\\b(stockholm|стокгольм)\\b", RegexOption.IGNORE_CASE) to "Стокгольм",
        Regex("\\b(warsaw|варшав\\w*)\\b", RegexOption.IGNORE_CASE) to "Варшава",
        Regex("\\b(london|лондон)\\b", RegexOption.IGNORE_CASE) to "Лондон",
        Regex("\\b(paris|париж)\\b", RegexOption.IGNORE_CASE) to "Париж",
        Regex("\\b(prague|праг\\w*)\\b", RegexOption.IGNORE_CASE) to "Прага",
        Regex("\\b(zurich|цюрих)\\b", RegexOption.IGNORE_CASE) to "Цюрих",
        Regex("\\b(vienna|вена)\\b", RegexOption.IGNORE_CASE) to "Вена",
        Regex("\\b(milan|милан)\\b", RegexOption.IGNORE_CASE) to "Милан",
        Regex("\\b(madrid|мадрид)\\b", RegexOption.IGNORE_CASE) to "Мадрид",
        Regex("\\b(istanbul|стамбул)\\b", RegexOption.IGNORE_CASE) to "Стамбул",
        Regex("\\b(moscow|москв\\w*)\\b", RegexOption.IGNORE_CASE) to "Москва",
        Regex("\\b(saint\\s*petersburg|petersburg|санкт-петербург|спб)\\b", RegexOption.IGNORE_CASE) to "Санкт-Петербург",
        Regex("\\b(tokyo|токио)\\b", RegexOption.IGNORE_CASE) to "Токио",
        Regex("\\b(tallinn|таллин\\w*)\\b", RegexOption.IGNORE_CASE) to "Таллин",
        Regex("\\b(riga|рига)\\b", RegexOption.IGNORE_CASE) to "Рига",
        Regex("\\b(vilnius|вильнюс)\\b", RegexOption.IGNORE_CASE) to "Вильнюс",
        Regex("\\b(new\\s+york|нью-йорк)\\b", RegexOption.IGNORE_CASE) to "Нью-Йорк",
        Regex("\\b(dallas|даллас)\\b", RegexOption.IGNORE_CASE) to "Даллас",
        Regex("\\b(los\\s+angeles|лос-анджелес)\\b", RegexOption.IGNORE_CASE) to "Лос-Анджелес",
        Regex("\\b(seattle|сиэтл)\\b", RegexOption.IGNORE_CASE) to "Сиэтл",
        Regex("\\b(miami|майами)\\b", RegexOption.IGNORE_CASE) to "Майами",
        Regex("\\b(dubai|дубай)\\b", RegexOption.IGNORE_CASE) to "Дубай",
        Regex("\\b(almaty|алматы)\\b", RegexOption.IGNORE_CASE) to "Алматы",
    )

    private val lock = Any()
    private val nodesById = ConcurrentHashMap<String, FoundNode>()
    private val itemsById = ConcurrentHashMap<String, VerifiedServerItem>()
    private val recentFailures = ConcurrentHashMap<String, Long>()
    private val fallbackCounter = AtomicInteger(0)

    private val mutableServers = MutableStateFlow<List<VerifiedServerItem>>(emptyList())
    val servers = mutableServers.asStateFlow()

    private val mutableScanState = MutableStateFlow(ServerScanState())
    val scanState = mutableScanState.asStateFlow()

    fun idFor(profile: VlessProfile): String {
        val raw = FeedParser.identity(profile)
        val digest = MessageDigest.getInstance("SHA-256").digest(raw.toByteArray(StandardCharsets.UTF_8))
        return buildString(16) {
            for (i in 0 until 8) {
                val b = digest[i].toInt() and 0xFF
                append("0123456789abcdef"[b ushr 4])
                append("0123456789abcdef"[b and 0x0F])
            }
        }
    }

    fun upsert(found: FoundNode, isRuWhitelist: Boolean = false): VerifiedServerItem {
        val id = idFor(found.profile)
        val now = System.currentTimeMillis()
        recentFailures.remove(id)
        recentFailures.remove(FeedParser.identity(found.profile))
        synchronized(lock) {
            val previous = itemsById[id]
            val ruFlag = isRuWhitelist || (previous?.isRuWhitelist == true) || FeedParser.isRuSni(found.profile.serverName)
            val label = previous?.label ?: uniqueLabelLocked(
                cleanDisplayName(found.profile, fallbackCounter.incrementAndGet(), ruFlag),
            )
            val item = VerifiedServerItem(
                id = id,
                label = label,
                securityLabel = found.profile.security.uppercase(),
                transportLabel = found.profile.network.uppercase(),
                isRuWhitelist = ruFlag,
                latencyMs = found.latencyMs.coerceAtLeast(1L),
                verifiedAtMillis = now,
            )
            nodesById[id] = found
            itemsById[id] = item
            publishSortedLocked()
            return item
        }
    }

    private fun uniqueLabelLocked(base: String): String {
        if ('#' in base) return base
        val existingLabels = itemsById.values.map { it.label }.toSet()
        if (base !in existingLabels) return base
        var n = 2
        while ("$base #$n" in existingLabels) n++
        return "$base #$n"
    }

    fun updateLatency(id: String, latencyMs: Long) {
        if (latencyMs <= 0L) return
        synchronized(lock) {
            val existing = itemsById[id] ?: return
            itemsById[id] = existing.copy(latencyMs = latencyMs, verifiedAtMillis = System.currentTimeMillis())
            nodesById[id]?.let { node -> nodesById[id] = node.copy(latencyMs = latencyMs) }
            publishSortedLocked()
        }
    }

    fun remove(id: String) {
        synchronized(lock) {
            nodesById.remove(id)
            itemsById.remove(id)
            publishSortedLocked()
        }
    }

    /** Records a short-lived failure so dead nodes are not picked again immediately. */
    fun markFailed(profile: VlessProfile) {
        val now = System.currentTimeMillis()
        val id = idFor(profile)
        recentFailures[id] = now
        recentFailures[FeedParser.identity(profile)] = now
        remove(id)
    }

    fun recentFailedIdentities(): Set<String> {
        val cutoff = System.currentTimeMillis() - FAILED_TTL_MS
        val active = HashSet<String>()
        recentFailures.entries.removeIf { it.value < cutoff }
        recentFailures.forEach { (key, ts) -> if (ts >= cutoff) active.add(key) }
        return active
    }

    fun clearFailures() {
        recentFailures.clear()
    }

    fun clear() {
        synchronized(lock) {
            nodesById.clear()
            itemsById.clear()
            fallbackCounter.set(0)
            mutableServers.value = emptyList()
        }
    }

    fun getNode(id: String): FoundNode? = nodesById[id]

    fun getItem(id: String): VerifiedServerItem? = itemsById[id]

    /** Returns the fastest fresh locally verified server matching exclusions and whitelist mode. */
    fun fastestFresh(
        excludedIdentities: Set<String> = emptySet(),
        maxLatencyMs: Long = Long.MAX_VALUE,
        requireWhitelist: Boolean = false,
    ): FoundNode? {
        val cutoff = System.currentTimeMillis() - FRESH_WINDOW_MS
        val snapshot = mutableServers.value
        for (item in snapshot) {
            if (item.verifiedAtMillis < cutoff) continue
            if (item.latencyMs > maxLatencyMs) continue
            if (requireWhitelist && !item.isRuWhitelist) continue
            val node = nodesById[item.id] ?: continue
            if (FeedParser.identity(node.profile) !in excludedIdentities && item.id !in excludedIdentities) {
                return node
            }
        }
        return null
    }

    fun publishScanState(state: ServerScanState) {
        mutableScanState.value = state
    }

    fun formatAgeRu(verifiedAtMillis: Long, nowMillis: Long = System.currentTimeMillis()): String {
        val sec = ((nowMillis - verifiedAtMillis) / 1_000L).coerceAtLeast(0L)
        return when {
            sec < 60L -> "только что"
            sec < 3_600L -> "${sec / 60L} мин назад"
            else -> "${sec / 3_600L} ч назад"
        }
    }

    /**
     * Produces a crisp Russian consumer label from a noisy community VLESS remark without exposing
     * raw IPs, Telegram spam, channel handles, URLs, or scraper hashes.
     */
    internal fun cleanDisplayName(profile: VlessProfile, fallbackNumber: Int = 1, isRuWhitelist: Boolean = false): String {
        val raw = profile.name
            .substringBefore('|')
            .filter { !it.isISOControl() }
            .replace(urlPattern, " ")
            .replace(handlePattern, " ")
            .trim()

        val flagCode = extractFlagCountryCode(raw)
        val city = cityKeywords.firstOrNull { (regex, _) -> regex.containsMatchIn(raw) }?.second
        if (flagCode != null) {
            val countryRu = countryNamesRu[flagCode]
            if (countryRu != null) {
                val flag = countryCodeToFlag(flagCode)
                return if (city != null) "$flag $countryRu · $city" else "$flag $countryRu"
            }
        }

        val keywordMatch = countryKeywords.firstOrNull { (regex, _) -> regex.containsMatchIn(raw) }?.second
        if (keywordMatch != null) {
            val (code, countryRu) = keywordMatch
            val flag = countryCodeToFlag(code)
            return if (city != null) "$flag $countryRu · $city" else "$flag $countryRu"
        }

        val cleaned = raw
            .substringBefore(" — ")
            .substringBefore(" - @")
            .replace(bracketTagPattern, " ")
            .replace(multiSpacePattern, " ")
            .trim(' ', '-', '_', '.', ',', ':', '/', '|', '[', ']', '(', ')', '•', '·')
            .take(28)
            .trim()

        val looksNoisy = cleaned.length < 3 ||
            ipPortPattern.matches(cleaned) ||
            scraperHashPattern.matches(cleaned) ||
            cleaned.equals(profile.server, ignoreCase = true) ||
            cleaned.startsWith("${profile.server}:", ignoreCase = true) ||
            cleaned.contains("---", ignoreCase = true) ||
            cleaned.contains("telegram", ignoreCase = true) ||
            cleaned.contains("v2ray", ignoreCase = true) ||
            cleaned.contains("freevpn", ignoreCase = true) ||
            cleaned.contains("openray", ignoreCase = true) ||
            cleaned.all { it.isDigit() || it == '#' || it == ' ' || it == '-' }

        return when {
            !looksNoisy -> cleaned
            isRuWhitelist -> "🇷🇺 RU-канал #$fallbackNumber"
            else -> "🌐 Сервер #$fallbackNumber"
        }
    }

    private fun extractFlagCountryCode(text: String): String? {
        var i = 0
        while (i < text.length) {
            val cp1 = text.codePointAt(i)
            val step1 = Character.charCount(cp1)
            if (cp1 in REGIONAL_A..REGIONAL_Z && i + step1 < text.length) {
                val cp2 = text.codePointAt(i + step1)
                if (cp2 in REGIONAL_A..REGIONAL_Z) {
                    val c1 = ('A'.code + (cp1 - REGIONAL_A)).toChar()
                    val c2 = ('A'.code + (cp2 - REGIONAL_A)).toChar()
                    return "$c1$c2"
                }
            }
            i += step1
        }
        return null
    }

    private fun countryCodeToFlag(code: String): String {
        val normalized = if (code == "UK") "GB" else code
        if (normalized.length != 2) return "🌐"
        val cp1 = REGIONAL_A + (normalized[0].uppercaseChar().code - 'A'.code)
        val cp2 = REGIONAL_A + (normalized[1].uppercaseChar().code - 'A'.code)
        return String(Character.toChars(cp1)) + String(Character.toChars(cp2))
    }

    private fun publishSortedLocked() {
        val sorted = itemsById.values.sortedWith(compareBy<VerifiedServerItem>({ it.latencyMs }, { !it.isRuWhitelist }))
        if (sorted.size > MAX_ITEMS) {
            sorted.drop(MAX_ITEMS).forEach { dropped ->
                itemsById.remove(dropped.id)
                nodesById.remove(dropped.id)
            }
        }
        mutableServers.value = sorted.take(MAX_ITEMS)
    }
}

/**
 * Application-scoped scanner that discovers multiple 100%-verified working servers directly from
 * this phone. Safe to run both when disconnected (before VPN permission) and while connected
 * (because Mike VPN excludes its own package from the TUN interface).
 */
internal object VerifiedServerScanner {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val lock = Any()
    private var scanJob: Job? = null

    fun start(
        context: Context,
        clearExisting: Boolean = false,
        whitelistOnly: Boolean = false,
        targetCount: Int = 18,
    ) {
        val appContext = context.applicationContext
        synchronized(lock) {
            scanJob?.cancel()
            if (clearExisting) {
                VerifiedServerStore.clear()
                VerifiedServerStore.clearFailures()
            }
            val currentVisible = countMatching(whitelistOnly)
            VerifiedServerStore.publishScanState(
                ServerScanState(
                    isScanning = true,
                    whitelistOnly = whitelistOnly,
                    step = if (whitelistOnly) "Загружаем RU/whitelist серверы…" else "Загружаем свежий список серверов…",
                    foundCount = currentVisible,
                ),
            )
            scanJob = scope.launch {
                try {
                    val finder = NodeFinder(appContext)
                    val summary = finder.scanWorking(
                        targetCount = targetCount,
                        whitelistOnly = whitelistOnly,
                        forceFeedRefresh = clearExisting,
                    ) { progress ->
                        VerifiedServerStore.publishScanState(
                            ServerScanState(
                                isScanning = true,
                                whitelistOnly = whitelistOnly,
                                step = progress.message,
                                reachable = progress.reachable,
                                probed = progress.probed,
                                total = progress.total,
                                foundCount = countMatching(whitelistOnly),
                            ),
                        )
                    }
                    val count = countMatching(whitelistOnly)
                    VerifiedServerStore.publishScanState(
                        ServerScanState(
                            isScanning = false,
                            whitelistOnly = whitelistOnly,
                            step = if (count > 0) "Найдено рабочих: $count" else "",
                            reachable = summary.reachable,
                            probed = summary.probed,
                            total = summary.total,
                            foundCount = count,
                            error = if (count == 0) summary.errorMessage else null,
                        ),
                    )
                } catch (_: CancellationException) {
                    VerifiedServerStore.publishScanState(
                        VerifiedServerStore.scanState.value.copy(
                            isScanning = false,
                            foundCount = countMatching(whitelistOnly),
                        ),
                    )
                } catch (_: Exception) {
                    val count = countMatching(whitelistOnly)
                    VerifiedServerStore.publishScanState(
                        VerifiedServerStore.scanState.value.copy(
                            isScanning = false,
                            whitelistOnly = whitelistOnly,
                            foundCount = count,
                            error = if (count == 0) "Не удалось проверить серверы. Попробуйте ещё раз." else null,
                        ),
                    )
                }
            }
        }
    }

    private fun countMatching(whitelistOnly: Boolean): Int {
        val all = VerifiedServerStore.servers.value
        return if (whitelistOnly) all.count { it.isRuWhitelist } else all.size
    }

    fun stop() {
        synchronized(lock) {
            scanJob?.cancel()
            scanJob = null
            val current = VerifiedServerStore.scanState.value
            if (current.isScanning) {
                VerifiedServerStore.publishScanState(
                    current.copy(
                        isScanning = false,
                        foundCount = countMatching(current.whitelistOnly),
                    ),
                )
            }
        }
    }
}
