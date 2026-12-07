package com.mikevpn.client.autoconnect

import android.content.Context
import com.mikevpn.client.VariantDiagnostics
import com.mikevpn.client.data.ProfileVault
import com.mikevpn.client.engine.CoreEnv
import com.mikevpn.client.engine.XrayConfigBuilder
import com.mikevpn.client.profile.VlessProfile
import com.mikevpn.client.profile.VlessUriParser
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.cancelChildren
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.joinAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import libv2ray.Libv2ray
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.PriorityBlockingQueue
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/** Live progress of the search, shown by the UI. Never contains links, UUIDs or addresses. */
internal data class SearchProgress(
    val message: String,
    val reachable: Int = 0,
    val probed: Int = 0,
    val total: Int = 0,
    val foundCount: Int = 0,
)

/** Outcome of a full multi-server discovery scan. */
internal data class ScanSummary(
    val reachable: Int,
    val probed: Int,
    val total: Int,
    val foundCount: Int,
    val errorMessage: String? = null,
)

/** Verified candidate together with the exact IP and HTTPS endpoint that succeeded on this phone. */
internal data class FoundNode(
    val profile: VlessProfile,
    val resolvedIp: String?,
    val matchedUrl: String,
    val latencyMs: Long,
)

internal class NoServerFoundException(message: String) : Exception(message)

/**
 * Finds a VLESS link that really carries HTTPS traffic on *this* phone and network.
 *
 * 1. Loads the freshest community feed (never downgrading a newer bundled/cached snapshot to a
 *    stale CDN mirror).
 * 2. Re-checks links that worked previously on this phone first (fast reconnect).
 * 3. Runs a unified TCP pre-filter -> priority-queue -> Xray probe pipeline across ALL candidates:
 *    - Detects Cloudflare IPv4 CIDRs on the resolved IP (not only SNI) so fast-SYN-ACK Cloudflare
 *      anycast edges never crowd out RU-SNI / whitelist / Reality relays.
 *    - Prioritizes verified RU-SNI -> verified whitelist Reality -> verified non-CF Reality ->
 *      unverified RU-SNI (RU-only relays geo-blocking US runners) -> non-CF TLS -> backups -> CF.
 *    - Spreads probes across unique /24 subnets and SNIs first instead of testing duplicates back
 *      to back.
 *    - Captures late Go completions from slow relays even after a worker moves past its soft
 *      timeout so no successful handshake is ever thrown away.
 *    - `Libv2ray.measureOutboundDelay` already performs 2 internal HTTPS GETs with TLS validation,
 *      so 1 passing call returns immediately and `MikeVpnService.verifyRunningTunnel` confirms a
 *      second independent HTTPS endpoint on the live TUN interface.
 */
internal class NodeFinder(context: Context) {
    private val appContext = context.applicationContext
    private val feed = NodeFeed(appContext)
    private val vault = ProfileVault(appContext)

    private data class TcpHit(val ip: String, val rttMs: Long)

    private data class ReachableCandidate(
        val candidate: Candidate,
        val resolvedIp: String,
        val bucket: Int,
        val diversityPenalty: Int,
        val tcpRttMs: Long,
    ) : Comparable<ReachableCandidate> {
        override fun compareTo(other: ReachableCandidate): Int {
            if (bucket != other.bucket) return bucket.compareTo(other.bucket)
            if (diversityPenalty != other.diversityPenalty) return diversityPenalty.compareTo(other.diversityPenalty)
            return tcpRttMs.compareTo(other.tcpRttMs)
        }
    }

    private class ProbeStats(val feedSource: NodeFeed.Source, val total: Int) {
        val reachable = AtomicInteger(0)
        val probed = AtomicInteger(0)
        val reset = AtomicInteger(0)
        val timeout = AtomicInteger(0)
        val refused = AtomicInteger(0)
        val urlBlocked = AtomicInteger(0)
        val configError = AtomicInteger(0)
        val refusedByCode = ConcurrentHashMap<String, AtomicInteger>()

        @Volatile
        var firstCoreErrorCode: String? = null

        fun recordRefused(code: String) {
            refused.incrementAndGet()
            refusedByCode.computeIfAbsent(code) { AtomicInteger(0) }.incrementAndGet()
        }

        fun recordCoreError(code: String) {
            configError.incrementAndGet()
            if (firstCoreErrorCode == null) firstCoreErrorCode = code
        }

        fun topRefusedSummary(): String {
            if (refusedByCode.isEmpty()) return ""
            val top = refusedByCode.entries
                .sortedByDescending { it.value.get() }
                .take(3)
                .joinToString(", ") { "${it.key}:${it.value.get()}" }
            return if (top.isNotEmpty()) " [$top]" else ""
        }

        fun summaryRu(): String = buildString {
            append("источник: ${feedSource.labelRu}, проверено: ${probed.get()}/$total, TCP: ${reachable.get()}, ")
            append("сброс: ${reset.get()}, таймаут: ${timeout.get()}, отказ: ${refused.get()}${topRefusedSummary()}")
            if (urlBlocked.get() > 0) append(", код: ${urlBlocked.get()}")
            if (configError.get() > 0) {
                append(", ядро: ${configError.get()}")
                firstCoreErrorCode?.let { append(" [$it]") }
            }
        }
    }

    /**
     * Collects working servers up to [targetCount] into [VerifiedServerStore], ordered live by
     * measured HTTPS latency. Also re-verifies previously saved working links first.
     */
    suspend fun scanWorking(
        targetCount: Int = DEFAULT_SCAN_TARGET,
        excluded: Set<String> = emptySet(),
        whitelistOnly: Boolean = false,
        forceFeedRefresh: Boolean = false,
        onProgress: (SearchProgress) -> Unit,
    ): ScanSummary {
        onProgress(
            SearchProgress(
                if (whitelistOnly) "Загружаем список RU/whitelist серверов" else "Загружаем свежий список серверов",
            ),
        )
        val loaded = feed.load(forceRefresh = forceFeedRefresh, fastFallback = whitelistOnly)
        if (loaded.candidates.isEmpty()) {
            return ScanSummary(0, 0, 0, 0, "Не удалось получить список серверов. Проверьте интернет.")
        }
        val preferred = vault.goodUris().mapNotNull { runCatching { VlessUriParser.parse(it) }.getOrNull() }
        val ordered = orderWithFailureFallback(loaded.candidates, preferred, excluded, whitelistOnly)
        if (ordered.isEmpty()) {
            val msg = if (whitelistOnly) {
                "В списке не найдено серверов для обхода белых списков. Попробуйте обновить список."
            } else {
                "Нет доступных серверов для проверки."
            }
            return ScanSummary(0, 0, 0, 0, msg)
        }

        CoreEnv.ensureInitialised(appContext)
        return withPools { tcpPool, nativePool, dispatcher ->
            val stats = ProbeStats(loaded.source, ordered.size)
            val runner = ProbeRunner(nativePool, Semaphore(MAX_INFLIGHT_NATIVE), stats)
            val foundIds = ConcurrentHashMap.newKeySet<String>()
            val stopSignal = CompletableDeferred<Unit>()
            val bestLatency = AtomicInteger(Int.MAX_VALUE)
            val tcpTimeout = if (whitelistOnly) WHITELIST_TCP_TIMEOUT_MS else TCP_TIMEOUT_MS
            val probeTimeout = if (whitelistOnly) WHITELIST_PROBE_TIMEOUT_MS else SOFT_PROBE_TIMEOUT_MS

            fun recordHit(candidate: Candidate, node: FoundNode) {
                val id = VerifiedServerStore.idFor(node.profile)
                val isNew = foundIds.add(id)
                val ruFlag = FeedParser.isWhitelistEligible(candidate, node.resolvedIp)
                VerifiedServerStore.upsert(node, isRuWhitelist = ruFlag)
                vault.rememberGoodUri(node.profile.originalUri)
                val lat = node.latencyMs.coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
                bestLatency.accumulateAndGet(lat) { cur, next -> if (next < cur) next else cur }
                if (isNew && foundIds.size >= targetCount) {
                    stopSignal.complete(Unit)
                }
            }

            fun report(base: String) {
                val count = foundIds.size
                val msg = if (count > 0) {
                    val best = bestLatency.get()
                    "Найдено: $count · лучший $best мс"
                } else {
                    base
                }
                onProgress(SearchProgress(msg, stats.reachable.get(), stats.probed.get(), stats.total, count))
            }

            val preferredIds = preferred.map(FeedParser::identity).toSet()
            val head = ordered.filter { FeedParser.identity(it.profile) in preferredIds }
            val rest = ordered.filter { FeedParser.identity(it.profile) !in preferredIds }

            if (head.isNotEmpty() && !stopSignal.isCompleted) {
                report("Перепроверяем сохранённые серверы")
                probePreferredAll(head, tcpPool, runner, dispatcher, stats, stopSignal, whitelistOnly, tcpTimeout, ::recordHit)
                report(if (whitelistOnly) "Ищем серверы для обхода белых списков" else "Ищем быстрые серверы")
            }

            if (rest.isNotEmpty() && !stopSignal.isCompleted) {
                runPriorityPipeline(
                    candidates = rest,
                    tcpPool = tcpPool,
                    runner = runner,
                    dispatcher = dispatcher,
                    stats = stats,
                    stopSignal = stopSignal,
                    budgetMs = SCAN_BUDGET_MS,
                    whitelistOnly = whitelistOnly,
                    tcpTimeoutMs = tcpTimeout,
                    probeTimeoutMs = probeTimeout,
                    onProgress = ::report,
                    onHit = ::recordHit,
                )
            }

            val totalFound = foundIds.size
            val modeTag = if (whitelistOnly) " [обход БС]" else ""
            if (totalFound > 0) {
                VariantDiagnostics.searchInfo("Скан$modeTag: найдено $totalFound (лучший ${bestLatency.get()} мс) · ${stats.summaryRu()}")
            } else {
                VariantDiagnostics.searchInfo("Скан$modeTag: рабочих не найдено · ${stats.summaryRu()}")
            }
            ScanSummary(
                reachable = stats.reachable.get(),
                probed = stats.probed.get(),
                total = stats.total,
                foundCount = totalFound,
                errorMessage = if (totalFound == 0) buildUserError(stats, whitelistOnly) else null,
            )
        }
    }

    /** @param excluded link identities that already failed in this session. */
    suspend fun find(
        excluded: Set<String>,
        whitelistOnly: Boolean = false,
        forceFeedRefresh: Boolean = false,
        onProgress: (SearchProgress) -> Unit,
    ): FoundNode {
        onProgress(
            SearchProgress(
                if (whitelistOnly) "Загружаем RU/whitelist серверы" else "Загружаем свежий список серверов",
            ),
        )
        val loaded = feed.load(forceRefresh = forceFeedRefresh, fastFallback = whitelistOnly)
        if (loaded.candidates.isEmpty()) {
            throw NoServerFoundException("Не удалось получить список серверов. Проверьте интернет.")
        }
        val verifiedCount = loaded.candidates.count { it.verified }
        val wlCount = loaded.candidates.count { FeedParser.isWhitelistEligible(it) }
        val modeTag = if (whitelistOnly) ", режим: обход БС" else ""
        VariantDiagnostics.searchInfo(
            "Список (${loaded.source.labelRu}$modeTag): всего ${loaded.candidates.size}, проверенных $verifiedCount, RU/WL $wlCount",
        )

        val preferred = vault.goodUris().mapNotNull { runCatching { VlessUriParser.parse(it) }.getOrNull() }
        val ordered = orderWithFailureFallback(loaded.candidates, preferred, excluded, whitelistOnly)
        if (ordered.isEmpty()) {
            val msg = if (whitelistOnly) {
                "Не осталось непроверенных RU/whitelist серверов. Нажмите ещё раз или временно отключите обход белых списков."
            } else {
                "Не осталось непроверенных серверов. Нажмите ещё раз, чтобы повторить."
            }
            throw NoServerFoundException(msg)
        }

        CoreEnv.ensureInitialised(appContext)
        return withPools { tcpPool, nativePool, dispatcher ->
            search(ordered, preferred, loaded.source, whitelistOnly, tcpPool, nativePool, dispatcher, onProgress)
        }
    }

    private fun orderWithFailureFallback(
        candidates: List<Candidate>,
        preferred: List<VlessProfile>,
        excluded: Set<String>,
        whitelistOnly: Boolean,
    ): List<Candidate> {
        val combinedExcluded = excluded + VerifiedServerStore.recentFailedIdentities()
        val strict = FeedParser.order(candidates, preferred, combinedExcluded, whitelistOnly = whitelistOnly)
        if (strict.isNotEmpty() || combinedExcluded.size == excluded.size) return strict
        // All remaining candidates were recently failed; clear temporary blacklist and retry once.
        VerifiedServerStore.clearFailures()
        return FeedParser.order(candidates, preferred, excluded, whitelistOnly = whitelistOnly)
    }

    private suspend fun <T> withPools(
        block: suspend (
            tcpPool: java.util.concurrent.Executor,
            nativePool: java.util.concurrent.Executor,
            dispatcher: CoroutineDispatcher,
        ) -> T,
    ): T {
        val tcpPool = Executors.newFixedThreadPool(TCP_PARALLELISM) { task ->
            Thread(task, "mikevpn-tcp").apply { isDaemon = true }
        }
        val nativePool = Executors.newFixedThreadPool(MAX_INFLIGHT_NATIVE) { task ->
            Thread(task, "mikevpn-xray-probe").apply { isDaemon = true }
        }
        val workerPool = Executors.newFixedThreadPool(WORKERS + 6) { task ->
            Thread(task, "mikevpn-search").apply { isDaemon = true }
        }
        val dispatcher = workerPool.asCoroutineDispatcher()
        return try {
            withContext(dispatcher) { block(tcpPool, nativePool, dispatcher) }
        } finally {
            tcpPool.shutdown()
            nativePool.shutdown()
            workerPool.shutdown()
        }
    }

    private suspend fun search(
        ordered: List<Candidate>,
        preferred: List<VlessProfile>,
        feedSource: NodeFeed.Source,
        whitelistOnly: Boolean,
        tcpPool: java.util.concurrent.Executor,
        nativePool: java.util.concurrent.Executor,
        dispatcher: CoroutineDispatcher,
        onProgress: (SearchProgress) -> Unit,
    ): FoundNode {
        val preferredIds = preferred.map(FeedParser::identity).toSet()
        val head = ordered.filter { FeedParser.identity(it.profile) in preferredIds }
        val rest = ordered.filter { FeedParser.identity(it.profile) !in preferredIds }
        val stats = ProbeStats(feedSource, ordered.size)
        val runner = ProbeRunner(nativePool, Semaphore(MAX_INFLIGHT_NATIVE), stats)
        val tcpTimeout = if (whitelistOnly) WHITELIST_TCP_TIMEOUT_MS else TCP_TIMEOUT_MS
        val probeTimeout = if (whitelistOnly) WHITELIST_PROBE_TIMEOUT_MS else SOFT_PROBE_TIMEOUT_MS
        val hitsLock = Any()
        val foundIds = HashSet<String>()
        var bestNode: FoundNode? = null

        fun currentBest(): FoundNode? = synchronized(hitsLock) { bestNode }
        fun currentCount(): Int = synchronized(hitsLock) { foundIds.size }

        fun report(message: String) {
            val best = currentBest()
            val count = currentCount()
            val display = if (best != null) {
                "Найден (${best.latencyMs} мс) — ищем быстрее…"
            } else {
                message
            }
            onProgress(SearchProgress(display, stats.reachable.get(), stats.probed.get(), stats.total, count))
        }

        // Stage 1 — previously working servers on this phone (parallel check; pick fastest!).
        if (head.isNotEmpty()) {
            report("Проверяем сохранённые рабочие серверы")
            val prefStop = CompletableDeferred<Unit>()
            probePreferredAll(head, tcpPool, runner, dispatcher, stats, prefStop, whitelistOnly, tcpTimeout) { candidate, node ->
                val ruFlag = FeedParser.isWhitelistEligible(candidate, node.resolvedIp)
                VerifiedServerStore.upsert(node, isRuWhitelist = ruFlag)
                vault.rememberGoodUri(node.profile.originalUri)
                synchronized(hitsLock) {
                    foundIds.add(VerifiedServerStore.idFor(node.profile))
                    val prev = bestNode
                    if (prev == null || node.latencyMs < prev.latencyMs) bestNode = node
                }
            }
            // Forget only saved links that failed this parallel check (never drop normal keys in WL mode).
            val aliveIds = synchronized(hitsLock) { foundIds.toSet() }
            if (!whitelistOnly) {
                head.forEach { candidate ->
                    if (VerifiedServerStore.idFor(candidate.profile) !in aliveIds) {
                        val stored = preferred.firstOrNull { FeedParser.identity(it) == FeedParser.identity(candidate.profile) }
                        if (stored != null) vault.forgetGoodUri(stored.originalUri)
                    }
                }
            }
            val prefBest = currentBest()
            if (prefBest != null && prefBest.latencyMs <= ACCEPTABLE_MS) {
                VariantDiagnostics.searchInfo("Найден быстрый из сохранённых (${prefBest.latencyMs} мс)")
                return prefBest
            }
        }

        val fallbackFromPreferred = currentBest()
        if (rest.isEmpty()) {
            if (fallbackFromPreferred != null) return fallbackFromPreferred
            throw NoServerFoundException("Нет подходящих серверов. Попробуйте ещё раз.")
        }

        // Stage 2 — unified priority-ordered TCP -> Xray pipeline with smart speed race.
        val searchTitle = if (whitelistOnly) "Ищем сервер для обхода белых списков" else "Ищем быстрый рабочий сервер"
        report(searchTitle)
        val stopSignal = CompletableDeferred<Unit>()
        val deadlineAtMs = AtomicLong(
            if (fallbackFromPreferred != null) System.currentTimeMillis() + SLOW_GRACE_MS else Long.MAX_VALUE,
        )

        fun tightenDeadline(targetMs: Long) {
            deadlineAtMs.accumulateAndGet(targetMs) { cur, next -> if (next < cur) next else cur }
        }

        coroutineScope {
            val watcher = launch(dispatcher) {
                while (!stopSignal.isCompleted) {
                    if (System.currentTimeMillis() >= deadlineAtMs.get()) {
                        stopSignal.complete(Unit)
                        break
                    }
                    delay(150L)
                }
            }
            try {
                runPriorityPipeline(
                    candidates = rest,
                    tcpPool = tcpPool,
                    runner = runner,
                    dispatcher = dispatcher,
                    stats = stats,
                    stopSignal = stopSignal,
                    budgetMs = SEARCH_BUDGET_MS,
                    whitelistOnly = whitelistOnly,
                    tcpTimeoutMs = tcpTimeout,
                    probeTimeoutMs = probeTimeout,
                    onProgress = ::report,
                    onHit = { candidate, node ->
                        val ruFlag = FeedParser.isWhitelistEligible(candidate, node.resolvedIp)
                        VerifiedServerStore.upsert(node, isRuWhitelist = ruFlag)
                        vault.rememberGoodUri(node.profile.originalUri)
                        val now = System.currentTimeMillis()
                        val (count, bestLat) = synchronized(hitsLock) {
                            foundIds.add(VerifiedServerStore.idFor(node.profile))
                            val prev = bestNode
                            if (prev == null || node.latencyMs < prev.latencyMs) bestNode = node
                            foundIds.size to (bestNode?.latencyMs ?: node.latencyMs)
                        }
                        when {
                            bestLat <= FAST_ENOUGH_MS -> tightenDeadline(now + FAST_GRACE_MS)
                            bestLat <= ACCEPTABLE_MS -> tightenDeadline(now + GOOD_GRACE_MS)
                            else -> tightenDeadline(now + SLOW_GRACE_MS)
                        }
                        if (count >= RACE_MAX_HITS) {
                            stopSignal.complete(Unit)
                        }
                        report(searchTitle)
                    },
                )
            } finally {
                watcher.cancel()
            }
        }

        val winner = currentBest()
        if (winner != null) {
            VariantDiagnostics.searchInfo(
                "Выбран лучший сервер (${winner.latencyMs} мс, всего найдено ${currentCount()}) · ${stats.summaryRu()}",
            )
            return winner
        }

        VariantDiagnostics.searchInfo("Поиск безуспешен · ${stats.summaryRu()}")
        throw NoServerFoundException(buildUserError(stats, whitelistOnly))
    }

    private fun buildUserError(stats: ProbeStats, whitelistOnly: Boolean): String {
        if (stats.reachable.get() == 0) {
            return if (whitelistOnly) {
                "Ни один RU/whitelist сервер не ответил по сети (проверено ${stats.total}). Проверьте интернет, повторите или временно отключите обход белых списков."
            } else {
                "Ни один сервер не ответил по сети (проверено ${stats.total}, источник: ${stats.feedSource.labelRu}). Проверьте интернет или отключите другой VPN."
            }
        }
        val details = buildString {
            append("проверено ${stats.probed.get()} из ${stats.total}, TCP: ${stats.reachable.get()}")
            if (stats.reset.get() > 0) append(", сброс: ${stats.reset.get()}")
            if (stats.timeout.get() > 0) append(", таймаут: ${stats.timeout.get()}")
            if (stats.refused.get() > 0) append(", отказ: ${stats.refused.get()}${stats.topRefusedSummary()}")
            if (stats.urlBlocked.get() > 0) append(", код: ${stats.urlBlocked.get()}")
            if (stats.configError.get() > 0) {
                append(", ошибка ядра: ${stats.configError.get()}")
                stats.firstCoreErrorCode?.let { append(" [$it]") }
            }
        }
        return when {
            whitelistOnly ->
                "В режиме обхода белых списков рабочий сервер не найден ($details). Попробуйте ещё раз или отключите режим, если используете обычный Wi-Fi."
            stats.timeout.get() > stats.reset.get() + stats.refused.get() ->
                "Серверы отвечают слишком медленно ($details). Попробуйте ещё раз или включите «Обход белых списков»."
            stats.feedSource != NodeFeed.Source.LIVE ->
                "Не удалось найти рабочий сервер по сохранённому списку ($details). Проверьте интернет и повторите."
            else ->
                "Сейчас не нашлось рабочего сервера ($details). Нажмите ещё раз — список обновляется каждые 30 минут."
        }
    }

    private suspend fun probePreferredAll(
        head: List<Candidate>,
        tcpPool: java.util.concurrent.Executor,
        runner: ProbeRunner,
        dispatcher: CoroutineDispatcher,
        stats: ProbeStats,
        stopSignal: CompletableDeferred<Unit>,
        whitelistOnly: Boolean,
        tcpTimeoutMs: Int,
        onHit: (Candidate, FoundNode) -> Unit,
    ) {
        withTimeoutOrNull(PREFERRED_BUDGET_MS) {
            coroutineScope {
                val fastGraceStarted = AtomicBoolean(false)
                val localStop = CompletableDeferred<Unit>()
                val isStopped: () -> Boolean = { stopSignal.isCompleted || localStop.isCompleted }
                val gate = Semaphore(WORKERS)
                val jobs = head.map { candidate ->
                    launch(dispatcher) {
                        gate.withPermit {
                            if (isStopped()) return@withPermit
                            val hit = resolveAndTcpConnect(candidate.profile, tcpPool, tcpTimeoutMs, isStopped)
                            if (hit != null && !isStopped()) {
                                if (whitelistOnly && !FeedParser.isWhitelistEligible(candidate, hit.ip)) {
                                    return@withPermit
                                }
                                stats.reachable.incrementAndGet()
                                runner.probe(candidate, hit.ip, PREFERRED_PROBE_TIMEOUT_MS, isStopped) { node ->
                                    onHit(candidate, node)
                                    if (node.latencyMs <= FAST_ENOUGH_MS && fastGraceStarted.compareAndSet(false, true)) {
                                        launch(dispatcher) {
                                            delay(FAST_GRACE_MS)
                                            localStop.complete(Unit)
                                        }
                                    }
                                }
                                stats.probed.incrementAndGet()
                            }
                        }
                    }
                }
                val doneWatcher = launch(dispatcher) {
                    jobs.joinAll()
                    localStop.complete(Unit)
                }
                val outerWatcher = launch(dispatcher) {
                    stopSignal.await()
                    localStop.complete(Unit)
                }
                localStop.await()
                doneWatcher.cancel()
                outerWatcher.cancel()
                coroutineContext.cancelChildren()
            }
        }
    }

    private suspend fun runPriorityPipeline(
        candidates: List<Candidate>,
        tcpPool: java.util.concurrent.Executor,
        runner: ProbeRunner,
        dispatcher: CoroutineDispatcher,
        stats: ProbeStats,
        stopSignal: CompletableDeferred<Unit>,
        budgetMs: Long,
        whitelistOnly: Boolean,
        tcpTimeoutMs: Int,
        probeTimeoutMs: Long,
        onProgress: (String) -> Unit,
        onHit: (Candidate, FoundNode) -> Unit,
    ) {
        withTimeoutOrNull(budgetMs) {
            coroutineScope {
                val queue = PriorityBlockingQueue<ReachableCandidate>()
                val signal = Channel<Unit>(Channel.CONFLATED)
                val producerDone = AtomicBoolean(false)
                val highPriorityReady = AtomicInteger(0)
                val groupCounts = ConcurrentHashMap<String, AtomicInteger>()
                val isStopped: () -> Boolean = { stopSignal.isCompleted }

                // Sort TCP scan order by static priority so the best nodes hit the queue first.
                val scanOrder = candidates.sortedBy { FeedParser.priorityBucket(it, whitelistOnly = whitelistOnly) }

                launch(dispatcher) {
                    val gate = Semaphore(TCP_PARALLELISM)
                    coroutineScope {
                        for (candidate in scanOrder) {
                            if (isStopped()) break
                            launch(dispatcher) {
                                gate.withPermit {
                                    if (isStopped()) return@withPermit
                                    val hit = resolveAndTcpConnect(candidate.profile, tcpPool, tcpTimeoutMs, isStopped)
                                    if (hit != null && !isStopped()) {
                                        if (whitelistOnly && !FeedParser.isWhitelistEligible(candidate, hit.ip)) {
                                            return@withPermit
                                        }
                                        val bucket = FeedParser.priorityBucket(candidate, hit.ip, whitelistOnly)
                                        val groupKey = diversityKey(hit.ip, candidate.profile.serverName)
                                        val penalty = groupCounts
                                            .computeIfAbsent(groupKey) { AtomicInteger(0) }
                                            .getAndIncrement()
                                        queue.offer(ReachableCandidate(candidate, hit.ip, bucket, penalty, hit.rttMs))
                                        if (bucket <= 2) highPriorityReady.incrementAndGet()
                                        stats.reachable.incrementAndGet()
                                        onProgress(stageLabel(bucket, stats.probed.get(), whitelistOnly))
                                        signal.trySend(Unit)
                                    }
                                }
                            }
                        }
                    }
                    producerDone.set(true)
                    signal.close()
                }

                // Brief head-start so the first worker batch picks high-priority relays first.
                val headStartEnd = System.currentTimeMillis() + HEAD_START_MS
                while (!isStopped() &&
                    !producerDone.get() &&
                    highPriorityReady.get() < WORKERS &&
                    System.currentTimeMillis() < headStartEnd
                ) {
                    delay(50L)
                }

                val workerJobs = List(WORKERS) {
                    launch(dispatcher) {
                        while (!isStopped()) {
                            val item = queue.poll()
                            if (item == null) {
                                if (producerDone.get()) break
                                val recv = signal.receiveCatching()
                                if (recv.isClosed && queue.isEmpty()) break
                                continue
                            }
                            val label = stageLabel(item.bucket, stats.probed.get(), whitelistOnly)
                            runner.probe(item.candidate, item.resolvedIp, probeTimeoutMs, isStopped) { node ->
                                onHit(item.candidate, node)
                            }
                            stats.probed.incrementAndGet()
                            onProgress(label)
                        }
                    }
                }

                launch(dispatcher) {
                    workerJobs.joinAll()
                    if (!stopSignal.isCompleted) delay(LATE_GRACE_MS)
                    stopSignal.complete(Unit)
                }

                stopSignal.await()
                coroutineContext.cancelChildren()
            }
        }
    }

    private fun stageLabel(bucket: Int, probed: Int, whitelistOnly: Boolean): String {
        if (probed == 0) {
            return if (whitelistOnly) "Ищем доступные RU/whitelist серверы" else "Проверяем доступность серверов"
        }
        if (whitelistOnly) {
            return when {
                bucket <= 1 -> "Проверяем RU-SNI Reality серверы"
                bucket <= 3 -> "Проверяем проверенные whitelist серверы"
                else -> "Проверяем резервные RU-серверы"
            }
        }
        return when {
            bucket == 0 -> "Проверяем быстрые Reality-серверы"
            bucket <= 2 -> "Проверяем RU/whitelist серверы"
            bucket <= 4 -> "Проверяем резервные RU-серверы"
            bucket == 5 -> "Проверяем TLS-серверы"
            bucket <= 7 -> "Проверяем резервные серверы"
            else -> "Проверяем дополнительные CDN-серверы"
        }
    }

    private fun diversityKey(ip: String, sni: String?): String {
        val prefix = if ('.' in ip) ip.substringBeforeLast('.') else ip.substringBefore("::")
        val host = sni?.trim()?.lowercase().orEmpty()
        return "$prefix|$host"
    }

    /**
     * Resolves [profile.server] via Android DNS (preferring IPv4, rejecting sinkhole addresses like
     * 0.0.0.0 / 127.0.0.1) and tests a TCP handshake. Returns the exact connected IP and RTT.
     */
    private suspend fun resolveAndTcpConnect(
        profile: VlessProfile,
        tcpPool: java.util.concurrent.Executor,
        tcpTimeoutMs: Int,
        isCancelled: () -> Boolean,
    ): TcpHit? {
        if (isCancelled()) return null
        val answer = CompletableDeferred<TcpHit?>()
        val host = profile.server.removePrefix("[").removeSuffix("]")
        try {
            tcpPool.execute {
                if (isCancelled()) {
                    answer.complete(null)
                    return@execute
                }
                val hit = try {
                    val addresses = InetAddress.getAllByName(host)
                        .filterNot { it.isAnyLocalAddress || it.isLoopbackAddress || it.isMulticastAddress }
                        .sortedBy { if (it is Inet4Address) 0 else 1 }
                        .take(2)
                    var connected: TcpHit? = null
                    for (addr in addresses) {
                        if (isCancelled()) break
                        val started = System.nanoTime()
                        try {
                            Socket().use { socket ->
                                socket.tcpNoDelay = true
                                socket.connect(InetSocketAddress(addr, profile.port), tcpTimeoutMs)
                            }
                            val ip = addr.hostAddress?.substringBefore('%')
                            if (!ip.isNullOrBlank()) {
                                val rttMs = ((System.nanoTime() - started) / 1_000_000L).coerceAtLeast(1L)
                                connected = TcpHit(ip, rttMs)
                                break
                            }
                        } catch (_: Exception) {
                            // Try secondary resolved address (e.g. second A record or IPv6).
                        }
                    }
                    connected
                } catch (_: Exception) {
                    null
                }
                answer.complete(hit)
            }
        } catch (_: Exception) {
            return null
        }
        return withTimeoutOrNull(tcpTimeoutMs + 1_000L) { answer.await() }
    }

    private sealed interface MeasureOutcome {
        data class Success(val delayMs: Long) : MeasureOutcome
        /** Outer VLESS tunnel worked, but the target site answered non-200/204 (e.g. 403/429). */
        data object UrlBlocked : MeasureOutcome
        /** Soft deadline hit; in-flight Go call can still deliver a late win to winnerSink. */
        data object Hung : MeasureOutcome
        /** TCP RST / EOF during outer handshake or relay. */
        data object Reset : MeasureOutcome
        /** Xray rejected the config JSON or failed to initialize/start (fixed static code). */
        data class ConfigError(val code: String) : MeasureOutcome
        /** Hard refusal, certificate, TLS alert, WS/gRPC, DNS or socket failure (fixed static code). */
        data class Refused(val code: String) : MeasureOutcome
    }

    /**
     * Runs Libv2ray.measureOutboundDelay on a bounded daemon pool gated by [nativeGate].
     * Any successful completion calls [onSuccess] even if it finishes after [timeoutMs], so slow
     * relays that finish late are still captured into the verified pool.
     */
    private class ProbeRunner(
        private val nativePool: java.util.concurrent.Executor,
        private val nativeGate: Semaphore,
        private val stats: ProbeStats,
    ) {
        suspend fun probe(
            candidate: Candidate,
            resolvedIp: String?,
            timeoutMs: Long,
            isCancelled: () -> Boolean,
            onSuccess: (FoundNode) -> Unit,
        ): FoundNode? {
            if (isCancelled()) return null
            val profile = candidate.profile
            val config = runCatching { XrayConfigBuilder.buildProbeConfig(profile, resolvedIp) }.getOrNull()
            if (config == null) {
                stats.recordCoreError("build")
                return null
            }

            val primaryUrl = PROBE_URLS[0]
            when (val first = measure(profile, resolvedIp, config, primaryUrl, timeoutMs, isCancelled, onSuccess)) {
                is MeasureOutcome.Success ->
                    return FoundNode(profile, resolvedIp, primaryUrl, first.delayMs)
                MeasureOutcome.UrlBlocked -> {
                    stats.urlBlocked.incrementAndGet()
                    for (altUrl in PROBE_URLS.drop(1)) {
                        if (isCancelled()) return null
                        when (val alt = measure(profile, resolvedIp, config, altUrl, timeoutMs, isCancelled, onSuccess)) {
                            is MeasureOutcome.Success ->
                                return FoundNode(profile, resolvedIp, altUrl, alt.delayMs)
                            MeasureOutcome.UrlBlocked -> stats.urlBlocked.incrementAndGet()
                            else -> break
                        }
                    }
                    return null
                }
                is MeasureOutcome.Refused -> {
                    stats.recordRefused(first.code)
                    if ((first.code == "x509" || first.code == "dns") && !isCancelled()) {
                        val altUrl = PROBE_URLS[1]
                        when (val alt = measure(profile, resolvedIp, config, altUrl, timeoutMs, isCancelled, onSuccess)) {
                            is MeasureOutcome.Success ->
                                return FoundNode(profile, resolvedIp, altUrl, alt.delayMs)
                            is MeasureOutcome.Refused -> stats.recordRefused(alt.code)
                            MeasureOutcome.Reset -> stats.reset.incrementAndGet()
                            MeasureOutcome.Hung -> stats.timeout.incrementAndGet()
                            MeasureOutcome.UrlBlocked -> stats.urlBlocked.incrementAndGet()
                            is MeasureOutcome.ConfigError -> stats.recordCoreError(alt.code)
                        }
                    }
                    return null
                }
                MeasureOutcome.Reset -> {
                    stats.reset.incrementAndGet()
                    return null
                }
                MeasureOutcome.Hung -> {
                    stats.timeout.incrementAndGet()
                    return null
                }
                is MeasureOutcome.ConfigError -> {
                    stats.recordCoreError(first.code)
                    return null
                }
            }
        }

        private suspend fun measure(
            profile: VlessProfile,
            resolvedIp: String?,
            config: String,
            url: String,
            timeoutMs: Long,
            isCancelled: () -> Boolean,
            onSuccess: (FoundNode) -> Unit,
        ): MeasureOutcome {
            if (isCancelled()) return MeasureOutcome.Hung
            var acquired = false
            var submitted = false
            val answer = CompletableDeferred<MeasureOutcome>()
            try {
                val gotPermit = withTimeoutOrNull(PERMIT_WAIT_MS) {
                    nativeGate.acquire()
                    acquired = true
                    true
                }
                if (gotPermit != true) return MeasureOutcome.Hung
                if (isCancelled()) return MeasureOutcome.Hung
                nativePool.execute {
                    val outcome = try {
                        if (isCancelled()) {
                            MeasureOutcome.Hung
                        } else {
                            val delay = Libv2ray.measureOutboundDelay(config, url)
                            if (delay >= 0) {
                                val node = FoundNode(profile, resolvedIp, url, delay)
                                runCatching { onSuccess(node) }
                                MeasureOutcome.Success(delay)
                            } else {
                                MeasureOutcome.Refused("neg")
                            }
                        }
                    } catch (exception: Exception) {
                        classifyError(exception.message.orEmpty())
                    } finally {
                        nativeGate.release()
                    }
                    answer.complete(outcome)
                }
                submitted = true
            } catch (_: Exception) {
                return MeasureOutcome.Refused("exec")
            } finally {
                if (acquired && !submitted) nativeGate.release()
            }
            return withTimeoutOrNull(timeoutMs) { answer.await() } ?: MeasureOutcome.Hung
        }

        private fun classifyError(rawMessage: String): MeasureOutcome {
            val text = rawMessage.lowercase()
            return when {
                "config load error" in text -> MeasureOutcome.ConfigError(
                    when {
                        "reality" in text -> "json-reality"
                        "tls" in text -> "json-tls"
                        "xhttp" in text || "splithttp" in text -> "json-xhttp"
                        "grpc" in text -> "json-grpc"
                        else -> "json"
                    },
                )
                "instance creation failed" in text -> MeasureOutcome.ConfigError(
                    when {
                        "xudp" in text || "reload environment" in text -> "init-env"
                        "asset" in text || "geo" in text -> "init-asset"
                        else -> "init"
                    },
                )
                "startup failed" in text -> MeasureOutcome.ConfigError("start")
                "invalid status" in text -> MeasureOutcome.UrlBlocked
                "deadline" in text || "timeout" in text || "timed out" in text || "canceled" in text ->
                    MeasureOutcome.Hung
                "reset by peer" in text || "broken pipe" in text || "unexpected eof" in text ||
                    text.endsWith("eof") || ": eof" in text ->
                    MeasureOutcome.Reset
                "x509" in text || "certificate" in text || "unknown authority" in text ->
                    MeasureOutcome.Refused("x509")
                "reality" in text || "tls:" in text || "remote error: tls" in text ||
                    "handshake" in text && "websocket" !in text ->
                    MeasureOutcome.Refused("tls")
                "websocket" in text || "bad handshake" in text ->
                    MeasureOutcome.Refused("ws")
                "http2" in text || "grpc" in text || "stream error" in text ->
                    MeasureOutcome.Refused("grpc")
                "no such host" in text || "lookup " in text ->
                    MeasureOutcome.Refused("dns")
                "connection refused" in text || "unreachable" in text || "no route" in text ||
                    "permission denied" in text ->
                    MeasureOutcome.Refused("conn")
                "closed" in text || "abort" in text ->
                    MeasureOutcome.Refused("closed")
                else -> MeasureOutcome.Refused("other")
            }
        }
    }

    companion object {
        /**
         * Independent HTTPS connectivity endpoints with valid TLS certificates across distinct
         * root CAs (Google Trust Services, DigiCert, Sectigo/Cloudflare) returning HTTP 204 or 200.
         * (www.msftconnecttest.com fails HTTPS SAN verification and is intentionally excluded.)
         */
        val PROBE_URLS = listOf(
            "https://www.gstatic.com/generate_204",
            "https://captive.apple.com/hotspot-detect.html",
            "https://detectportal.firefox.com/success.txt",
            "https://cp.cloudflare.com/generate_204",
            "https://www.google.com/generate_204",
        )
        private const val WORKERS = 20
        private const val MAX_INFLIGHT_NATIVE = 32
        private const val TCP_PARALLELISM = 48
        private const val TCP_TIMEOUT_MS = 2_800
        private const val WHITELIST_TCP_TIMEOUT_MS = 3_400
        private const val HEAD_START_MS = 700L
        private const val PERMIT_WAIT_MS = 18_000L
        // Soft per-worker deadline; Go continues up to its own timeout and still captures late wins.
        private const val SOFT_PROBE_TIMEOUT_MS = 9_000L
        private const val WHITELIST_PROBE_TIMEOUT_MS = 11_000L
        private const val PREFERRED_PROBE_TIMEOUT_MS = 6_500L
        private const val PREFERRED_BUDGET_MS = 10_000L
        private const val SEARCH_BUDGET_MS = 105_000L
        private const val SCAN_BUDGET_MS = 95_000L
        private const val LATE_GRACE_MS = 2_500L
        // Smart speed-race thresholds so auto-connect does not settle immediately on a 5000 ms node.
        private const val FAST_ENOUGH_MS = 650L
        private const val ACCEPTABLE_MS = 1_500L
        private const val FAST_GRACE_MS = 1_500L
        private const val GOOD_GRACE_MS = 5_000L
        private const val SLOW_GRACE_MS = 12_000L
        private const val RACE_MAX_HITS = 5
        private const val DEFAULT_SCAN_TARGET = 18
    }
}
