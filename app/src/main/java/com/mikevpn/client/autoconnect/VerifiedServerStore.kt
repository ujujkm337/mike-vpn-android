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
 * (opaque SHA-256 id, cleaned label without spam/IPs, protocol tags and measured HTTPS latency).
 */
internal object VerifiedServerStore {
    private const val MAX_ITEMS = 40
    private const val FRESH_WINDOW_MS = 20L * 60L * 1_000L

    private val urlPattern = Regex("https?://\\S+|t\\.me/\\S+", RegexOption.IGNORE_CASE)
    private val handlePattern = Regex("@[A-Za-z0-9_]{2,}")
    private val bracketSpamPattern = Regex("\\[(?:BL|WL|FREE|VIP|TG|AD|BOT)[^\\]]*\\]", RegexOption.IGNORE_CASE)
    private val ipPortPattern = Regex("^\\[?[0-9a-fA-F:.]+\\]?(?::\\d+)?$")
    private val multiSpacePattern = Regex("\\s{2,}")

    private val lock = Any()
    private val nodesById = ConcurrentHashMap<String, FoundNode>()
    private val itemsById = ConcurrentHashMap<String, VerifiedServerItem>()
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
        synchronized(lock) {
            val previous = itemsById[id]
            val ruFlag = isRuWhitelist || (previous?.isRuWhitelist == true) || FeedParser.isRuSni(found.profile.serverName)
            val label = previous?.label ?: cleanDisplayName(found.profile, fallbackCounter.incrementAndGet(), ruFlag)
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

    /** Returns the fastest fresh locally verified server whose identity/id is not excluded. */
    fun fastestFresh(excludedIdentities: Set<String> = emptySet(), maxLatencyMs: Long = Long.MAX_VALUE): FoundNode? {
        val cutoff = System.currentTimeMillis() - FRESH_WINDOW_MS
        val snapshot = mutableServers.value
        for (item in snapshot) {
            if (item.verifiedAtMillis < cutoff) continue
            if (item.latencyMs > maxLatencyMs) continue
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

    internal fun cleanDisplayName(profile: VlessProfile, fallbackNumber: Int = 1, isRuWhitelist: Boolean = false): String {
        val raw = profile.name
            .substringBefore('|')
            .substringBefore(" — ")
            .substringBefore(" - @")
        val cleaned = raw
            .replace(urlPattern, " ")
            .replace(handlePattern, " ")
            .replace(bracketSpamPattern, " ")
            .filter { !it.isISOControl() }
            .replace(multiSpacePattern, " ")
            .trim(' ', '-', '_', '.', ',', ':', '/', '|', '[', ']', '(', ')', '•', '·')
            .take(32)
            .trim()
        val looksLikeRawIp = cleaned.isEmpty() ||
            ipPortPattern.matches(cleaned) ||
            cleaned.equals(profile.server, ignoreCase = true) ||
            cleaned.startsWith("${profile.server}:", ignoreCase = true) ||
            cleaned.contains("---", ignoreCase = true) ||
            cleaned.contains("telegram", ignoreCase = true)
        return if (!looksLikeRawIp && cleaned.length >= 2) {
            cleaned
        } else if (isRuWhitelist) {
            "RU-канал #$fallbackNumber"
        } else {
            "Сервер #$fallbackNumber"
        }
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

    fun start(context: Context, clearExisting: Boolean = false, targetCount: Int = 15) {
        val appContext = context.applicationContext
        synchronized(lock) {
            scanJob?.cancel()
            if (clearExisting) VerifiedServerStore.clear()
            VerifiedServerStore.publishScanState(
                ServerScanState(
                    isScanning = true,
                    step = "Загружаем свежий список серверов…",
                    foundCount = VerifiedServerStore.servers.value.size,
                ),
            )
            scanJob = scope.launch {
                try {
                    val finder = NodeFinder(appContext)
                    val summary = finder.scanWorking(targetCount = targetCount) { progress ->
                        VerifiedServerStore.publishScanState(
                            ServerScanState(
                                isScanning = true,
                                step = progress.message,
                                reachable = progress.reachable,
                                probed = progress.probed,
                                total = progress.total,
                                foundCount = VerifiedServerStore.servers.value.size,
                            ),
                        )
                    }
                    val count = VerifiedServerStore.servers.value.size
                    VerifiedServerStore.publishScanState(
                        ServerScanState(
                            isScanning = false,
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
                            foundCount = VerifiedServerStore.servers.value.size,
                        ),
                    )
                } catch (_: Exception) {
                    val count = VerifiedServerStore.servers.value.size
                    VerifiedServerStore.publishScanState(
                        VerifiedServerStore.scanState.value.copy(
                            isScanning = false,
                            foundCount = count,
                            error = if (count == 0) "Не удалось проверить серверы. Попробуйте ещё раз." else null,
                        ),
                    )
                }
            }
        }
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
                        foundCount = VerifiedServerStore.servers.value.size,
                    ),
                )
            }
        }
    }
}
