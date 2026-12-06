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
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger

/** Live progress of the search, shown by the UI. Never contains links, UUIDs or addresses. */
internal data class SearchProgress(
    val message: String,
    val reachable: Int = 0,
    val probed: Int = 0,
    val total: Int = 0,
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
 * 1. Loads the fresh diversified community feed (primary raw GitHub + CDN mirrors, cache and
 *    bundled snapshot as offline fallbacks).
 * 2. Re-checks links that worked previously on this phone first (usually a second or two).
 * 3. Runs a bounded TCP pre-filter across **all** verified links (interleaved across RU-SNI /
 *    whitelist relays, non-Cloudflare Reality/TLS, and Cloudflare fallback). TCP-alive nodes flow
 *    to the Xray worker pool in arrival order (fastest from THIS phone first!), carrying the exact
 *    resolved IP address so Go does not hit DNS mismatches or blocked round-robin CDN IPs.
 * 4. If needed, repeats for unverified TCP-alive backups (crucial for RU-only whitelist relays that
 *    geo-block US GitHub runners).
 * 5. Accepts 2 independent HTTPS endpoints as an immediate winner; keeps any 1-endpoint HTTPS pass
 *    as a high-priority fallback and retries timed-out/slow relays patiently at low concurrency.
 */
internal class NodeFinder(context: Context) {
    private val appContext = context.applicationContext
    private val feed = NodeFeed(appContext)
    private val vault = ProfileVault(appContext)

    private data class ReachableCandidate(val candidate: Candidate, val resolvedIp: String?)

    private class ProbeStats(val feedSource: NodeFeed.Source, val total: Int) {
        val reachable = AtomicInteger(0)
        val probed = AtomicInteger(0)
        val reset = AtomicInteger(0)
        val timeout = AtomicInteger(0)
        val refused = AtomicInteger(0)
        val urlBlocked = AtomicInteger(0)
        val configError = AtomicInteger(0)
        @Volatile
        var firstCoreErrorCode: String? = null

        fun recordCoreError(code: String) {
            configError.incrementAndGet()
            if (firstCoreErrorCode == null) firstCoreErrorCode = code
        }

        fun summaryRu(): String = buildString {
            append("источник: ${feedSource.labelRu}, проверено: ${probed.get()}/$total, TCP: ${reachable.get()}, ")
            append("сброс: ${reset.get()}, таймаут: ${timeout.get()}, отказ: ${refused.get()}")
            if (configError.get() > 0) {
                append(", ядро: ${configError.get()}")
                firstCoreErrorCode?.let { append(" [$it]") }
            }
        }
    }

    /** @param excluded link identities that already failed in this session. */
    suspend fun find(excluded: Set<String>, onProgress: (SearchProgress) -> Unit): FoundNode {
        onProgress(SearchProgress("Загружаем свежий список серверов"))
        val loaded = feed.load()
        if (loaded.candidates.isEmpty()) {
            throw NoServerFoundException("Не удалось получить список серверов. Проверьте интернет.")
        }
        val verifiedCount = loaded.candidates.count { it.verified }
        val wlCount = loaded.candidates.count { it.whitelist || it.ruSni }
        VariantDiagnostics.searchInfo(
            "Feed (${loaded.source.labelRu}): ${loaded.candidates.size} всего, $verifiedCount проверенных, $wlCount RU/WL",
        )
        CoreEnv.ensureInitialised(appContext)

        val preferred = vault.goodUris().mapNotNull { runCatching { VlessUriParser.parse(it) }.getOrNull() }
        val ordered = FeedParser.order(loaded.candidates, preferred, excluded)
        if (ordered.isEmpty()) throw NoServerFoundException("Нет подходящих серверов. Попробуйте ещё раз.")

        // Separate bounded pools: TCP connect threads cannot starve native Xray probes, and timed-out
        // Go calls cannot spawn unbounded OS threads / leak unlimited Xray-core instances in RAM.
        val tcpPool = Executors.newFixedThreadPool(TCP_PARALLELISM) { runnable ->
            Thread(runnable, "mikevpn-tcp").apply { isDaemon = true }
        }
        val nativePool = Executors.newFixedThreadPool(MAX_INFLIGHT_NATIVE) { runnable ->
            Thread(runnable, "mikevpn-xray-probe").apply { isDaemon = true }
        }
        val workerPool = Executors.newFixedThreadPool(WORKERS + 4) { runnable ->
            Thread(runnable, "mikevpn-worker").apply { isDaemon = true }
        }
        val dispatcher = workerPool.asCoroutineDispatcher()
        try {
            return withContext(dispatcher) {
                search(ordered, preferred, loaded.source, tcpPool, nativePool, dispatcher, onProgress)
            }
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
        val partialQueue = ConcurrentLinkedQueue<FoundNode>()
        val slowQueue = ConcurrentLinkedQueue<ReachableCandidate>()

        fun report(message: String) = onProgress(
            SearchProgress(message, stats.reachable.get(), stats.probed.get(), stats.total),
        )

        // Stage 1 — previously working servers on this phone (fast reconnect, 1 HTTPS success enough).
        if (head.isNotEmpty()) {
            report("Проверяем последний рабочий сервер")
            val reconnected = probePreferred(head, tcpPool, runner, dispatcher, stats)
            if (reconnected != null) {
                VariantDiagnostics.searchInfo("Найден из сохранённых (${reconnected.latencyMs} мс)")
                return reconnected
            }
            head.forEach { candidate ->
                val stored = preferred.firstOrNull { FeedParser.identity(it) == FeedParser.identity(candidate.profile) }
                if (stored != null) vault.forgetGoodUri(stored.originalUri)
            }
        }

        if (rest.isEmpty()) throw NoServerFoundException("Нет подходящих серверов. Попробуйте ещё раз.")

        // Stage 2 — ALL verified feed servers (interleaved: RU-SNI/whitelist, Reality, TLS, CF).
        // Never truncate to top 80: Russian relays sit at higher US-runner latency and must be tried!
        val proven = rest.filter { it.verified }
        if (proven.isNotEmpty()) {
            report("Проверяем проверенные серверы")
            val found = runTcpFedSearch(
                candidates = proven,
                tcpPool = tcpPool,
                runner = runner,
                dispatcher = dispatcher,
                budgetMs = PROVEN_BUDGET_MS,
                workers = WORKERS,
                stats = stats,
                partialSink = partialQueue,
                slowSink = slowQueue,
                stageLabel = "Проверяем проверенные серверы",
                onProgress = ::report,
            )
            if (found != null) {
                VariantDiagnostics.searchInfo("Найден проверенный (${found.latencyMs} мс) · ${stats.summaryRu()}")
                return found
            }
            // If a server already carried real HTTPS traffic for 1 independent endpoint, prefer it immediately
            // (MikeVpnService verifies the live tunnel right after starting it).
            bestPartial(partialQueue)?.let { partial ->
                VariantDiagnostics.searchInfo("Найден по 1 HTTPS-проверке (${partial.latencyMs} мс) · ${stats.summaryRu()}")
                return partial
            }
        }

        // Stage 3 — Unverified TCP-alive backup pool (prioritizing RU-SNI / whitelist-only servers
        // that may geo-block US GitHub runners yet work cleanly inside Russia).
        val backups = rest.filter { !it.verified }
        if (backups.isNotEmpty()) {
            report("Проверяем резервные серверы")
            val found = runTcpFedSearch(
                candidates = backups,
                tcpPool = tcpPool,
                runner = runner,
                dispatcher = dispatcher,
                budgetMs = BACKUP_BUDGET_MS,
                workers = WORKERS,
                stats = stats,
                partialSink = partialQueue,
                slowSink = slowQueue,
                stageLabel = "Проверяем резервные серверы",
                onProgress = ::report,
            )
            if (found != null) {
                VariantDiagnostics.searchInfo("Найден резервный (${found.latencyMs} мс) · ${stats.summaryRu()}")
                return found
            }
            bestPartial(partialQueue)?.let { partial ->
                VariantDiagnostics.searchInfo("Найден резервный по 1 HTTPS (${partial.latencyMs} мс) · ${stats.summaryRu()}")
                return partial
            }
        }

        // Stage 4 — Patient retry on slow-but-alive relays (congested LTE / double-hop relays).
        val slow = slowQueue.toList()
            .distinctBy { FeedParser.identity(it.candidate.profile) }
            .sortedBy { if (it.candidate.whitelist || it.candidate.ruSni) 0 else 1 }
            .take(RELAXED_LIMIT)
        if (slow.isNotEmpty()) {
            report("Повторно проверяем медленные серверы")
            val found = withTimeoutOrNull(RELAXED_BUDGET_MS) {
                coroutineScope {
                    val result = CompletableDeferred<FoundNode?>()
                    val queue = ConcurrentLinkedQueue(slow)
                    val workers = List(RELAXED_WORKERS) {
                        launch(dispatcher) {
                            while (!result.isCompleted) {
                                val item = queue.poll() ?: break
                                val outcome = runner.probe(item.candidate, item.resolvedIp, relaxed = true)
                                stats.probed.incrementAndGet()
                                report("Повторно проверяем медленные серверы")
                                when (outcome) {
                                    is ProbeResult.Ok -> {
                                        result.complete(outcome.found)
                                        break
                                    }
                                    is ProbeResult.Partial -> {
                                        result.complete(outcome.found)
                                        break
                                    }
                                    else -> Unit
                                }
                            }
                        }
                    }
                    launch(dispatcher) {
                        workers.joinAll()
                        result.complete(null)
                    }
                    val winner = result.await()
                    coroutineContext.cancelChildren()
                    winner
                }
            }
            if (found != null) {
                VariantDiagnostics.searchInfo("Найден медленный (${found.latencyMs} мс) · ${stats.summaryRu()}")
                return found
            }
        }

        VariantDiagnostics.searchInfo("Поиск безуспешен · ${stats.summaryRu()}")
        throw NoServerFoundException(buildUserError(stats))
    }

    private fun bestPartial(queue: ConcurrentLinkedQueue<FoundNode>): FoundNode? {
        val items = generateSequence { queue.poll() }.toList()
        return items.minByOrNull { it.latencyMs }
    }

    private fun buildUserError(stats: ProbeStats): String {
        if (stats.reachable.get() == 0) {
            return "Ни один сервер не ответил по сети (проверено ${stats.total}, источник: ${stats.feedSource.labelRu}). Проверьте интернет или отключите другой VPN."
        }
        val details = buildString {
            append("проверено ${stats.probed.get()} из ${stats.total}, TCP: ${stats.reachable.get()}")
            if (stats.reset.get() > 0) append(", сброс: ${stats.reset.get()}")
            if (stats.timeout.get() > 0) append(", таймаут: ${stats.timeout.get()}")
            if (stats.refused.get() > 0) append(", отказ: ${stats.refused.get()}")
            if (stats.configError.get() > 0) {
                append(", ошибка ядра: ${stats.configError.get()}")
                stats.firstCoreErrorCode?.let { append(" [$it]") }
            }
        }
        return when {
            stats.timeout.get() > stats.reset.get() + stats.refused.get() ->
                "Серверы отвечают слишком медленно ($details). Попробуйте ещё раз на более стабильной сети."
            stats.feedSource != NodeFeed.Source.LIVE ->
                "Не удалось найти рабочий сервер по сохранённому списку ($details). Проверьте доступ к интернету и повторите."
            else ->
                "Сейчас не нашлось рабочего сервера ($details). Нажмите ещё раз — список обновляется каждые полчаса."
        }
    }

    private suspend fun probePreferred(
        head: List<Candidate>,
        tcpPool: java.util.concurrent.Executor,
        runner: ProbeRunner,
        dispatcher: CoroutineDispatcher,
        stats: ProbeStats,
    ): FoundNode? = withTimeoutOrNull(PREFERRED_BUDGET_MS) {
        coroutineScope {
            val result = CompletableDeferred<FoundNode?>()
            val gate = Semaphore(3)
            val remaining = AtomicInteger(head.size)
            head.forEach { candidate ->
                launch(dispatcher) {
                    val found = gate.withPermit {
                        if (result.isCompleted) return@withPermit null
                        val ip = resolveAndTcpConnect(candidate.profile, tcpPool) ?: return@withPermit null
                        stats.reachable.incrementAndGet()
                        val verdict = runner.probe(candidate, ip, relaxed = true)
                        stats.probed.incrementAndGet()
                        when (verdict) {
                            is ProbeResult.Ok -> verdict.found
                            is ProbeResult.Partial -> verdict.found
                            else -> null
                        }
                    }
                    if (found != null) result.complete(found)
                    if (remaining.decrementAndGet() == 0) result.complete(null)
                }
            }
            val winner = result.await()
            coroutineContext.cancelChildren()
            winner
        }
    }

    private suspend fun runTcpFedSearch(
        candidates: List<Candidate>,
        tcpPool: java.util.concurrent.Executor,
        runner: ProbeRunner,
        dispatcher: CoroutineDispatcher,
        budgetMs: Long,
        workers: Int,
        stats: ProbeStats,
        partialSink: ConcurrentLinkedQueue<FoundNode>,
        slowSink: ConcurrentLinkedQueue<ReachableCandidate>,
        stageLabel: String,
        onProgress: (String) -> Unit,
    ): FoundNode? = withTimeoutOrNull(budgetMs) {
        coroutineScope {
            val reachable = Channel<ReachableCandidate>(Channel.UNLIMITED)
            val result = CompletableDeferred<FoundNode?>()

            // Producer: bounded TCP pre-filter feeding fastest-responding nodes first.
            launch(dispatcher) {
                val gate = Semaphore(TCP_PARALLELISM)
                coroutineScope {
                    candidates.forEach { candidate ->
                        if (result.isCompleted) return@forEach
                        launch(dispatcher) {
                            gate.withPermit {
                                if (result.isCompleted) return@withPermit
                                val ip = resolveAndTcpConnect(candidate.profile, tcpPool)
                                if (ip != null) {
                                    stats.reachable.incrementAndGet()
                                    onProgress(stageLabel)
                                    reachable.trySend(ReachableCandidate(candidate, ip))
                                }
                            }
                        }
                    }
                }
                reachable.close()
            }

            // Consumers: real Xray-core HTTPS probe pool.
            val workerJobs = List(workers) {
                launch(dispatcher) {
                    for (item in reachable) {
                        if (result.isCompleted) break
                        val outcome = runner.probe(item.candidate, item.resolvedIp, relaxed = false)
                        stats.probed.incrementAndGet()
                        onProgress(stageLabel)
                        when (outcome) {
                            is ProbeResult.Ok -> {
                                result.complete(outcome.found)
                                break
                            }
                            is ProbeResult.Partial -> partialSink.add(outcome.found)
                            ProbeResult.Slow -> slowSink.add(item)
                            ProbeResult.Dead -> Unit
                        }
                    }
                }
            }
            launch(dispatcher) {
                workerJobs.joinAll()
                result.complete(null)
            }
            val winner = result.await()
            coroutineContext.cancelChildren()
            winner
        }
    }

    /**
     * Resolves [profile.server] via Android DNS (preferring IPv4, rejecting sinkhole addresses like
     * 0.0.0.0 / 127.0.0.1) and tests a TCP handshake. Returns the exact connected IP string on
     * success, or null if unreachable.
     */
    private suspend fun resolveAndTcpConnect(
        profile: VlessProfile,
        tcpPool: java.util.concurrent.Executor,
    ): String? {
        val answer = CompletableDeferred<String?>()
        val host = profile.server.removePrefix("[").removeSuffix("]")
        try {
            tcpPool.execute {
                val connectedIp = try {
                    val addresses = InetAddress.getAllByName(host)
                        .filterNot { it.isAnyLocalAddress || it.isLoopbackAddress || it.isMulticastAddress }
                        .sortedBy { if (it is Inet4Address) 0 else 1 }
                        .take(2)
                    var hit: String? = null
                    for (addr in addresses) {
                        try {
                            Socket().use { socket ->
                                socket.tcpNoDelay = true
                                socket.connect(InetSocketAddress(addr, profile.port), TCP_TIMEOUT_MS)
                            }
                            hit = addr.hostAddress?.substringBefore('%')
                            break
                        } catch (_: Exception) {
                            // Try secondary resolved address (e.g. IPv6 or second A record).
                        }
                    }
                    hit
                } catch (_: Exception) {
                    null
                }
                answer.complete(connectedIp)
            }
        } catch (_: Exception) {
            return null
        }
        return withTimeoutOrNull(TCP_TIMEOUT_MS + 1_500L) { answer.await() }
    }

    private sealed interface ProbeResult {
        data class Ok(val found: FoundNode) : ProbeResult
        data class Partial(val found: FoundNode) : ProbeResult
        data object Slow : ProbeResult
        data object Dead : ProbeResult
    }

    private sealed interface MeasureOutcome {
        data class Success(val delayMs: Long) : MeasureOutcome
        /** Outer VLESS tunnel worked, but the target site answered non-200/204 (e.g. 403/429). */
        data object UrlBlocked : MeasureOutcome
        /** Timed out or hit Go deadline — relay may still be alive on a slower path. */
        data object Hung : MeasureOutcome
        /** TCP RST / EOF — may be DPI interference or a transient reset. */
        data object Reset : MeasureOutcome
        /** Xray rejected the config JSON or failed to initialize the outbound (fixed static code). */
        data class ConfigError(val code: String) : MeasureOutcome
        /** Hard refusal, DNS error, invalid certificate, or handshake failure. */
        data object Refused : MeasureOutcome
    }

    /**
     * Runs Libv2ray.measureOutboundDelay on a bounded daemon thread pool gated by [nativeGate], so
     * abandoned timed-out Go probes never explode thread count or RAM on the phone.
     */
    private class ProbeRunner(
        private val nativePool: java.util.concurrent.Executor,
        private val nativeGate: Semaphore,
        private val stats: ProbeStats,
    ) {
        suspend fun probe(candidate: Candidate, resolvedIp: String?, relaxed: Boolean): ProbeResult {
            val profile = candidate.profile
            val config = runCatching { XrayConfigBuilder.buildProbeConfig(profile, resolvedIp) }.getOrNull()
            if (config == null) {
                stats.recordCoreError("build")
                return ProbeResult.Dead
            }
            val required = if (relaxed) 1 else REQUIRED_SUCCESSES
            var bestDelay = Long.MAX_VALUE
            var firstMatchedUrl: String? = null
            var successes = 0
            var hadTimeout = false
            var resets = 0
            var refusals = 0

            val urls = if (relaxed) PROBE_URLS.take(3) else PROBE_URLS
            for (index in urls.indices) {
                val url = urls[index]
                val timeoutMs = when {
                    relaxed -> RELAXED_PROBE_TIMEOUT_MS
                    successes > 0 -> CONFIRM_PROBE_TIMEOUT_MS
                    else -> FIRST_PROBE_TIMEOUT_MS
                }
                when (val outcome = measure(config, url, timeoutMs)) {
                    is MeasureOutcome.Success -> {
                        successes++
                        if (outcome.delayMs < bestDelay) bestDelay = outcome.delayMs
                        if (firstMatchedUrl == null) firstMatchedUrl = url
                        if (successes >= required) {
                            return ProbeResult.Ok(FoundNode(profile, resolvedIp, firstMatchedUrl, bestDelay))
                        }
                    }
                    MeasureOutcome.UrlBlocked -> {
                        stats.urlBlocked.incrementAndGet()
                        // Tunnel reached the internet, only this endpoint returned non-200/204; try next URL.
                    }
                    MeasureOutcome.Hung -> {
                        hadTimeout = true
                        stats.timeout.incrementAndGet()
                        // On strict first probe, defer hanging relay to Stage 4 instead of stalling workers.
                        if (!relaxed && successes == 0) return ProbeResult.Slow
                    }
                    MeasureOutcome.Reset -> {
                        resets++
                        stats.reset.incrementAndGet()
                        // Two resets in a row with zero successes means DPI/server reset on outer tunnel.
                        if (successes == 0 && resets >= 2) {
                            return if (!relaxed && (candidate.whitelist || candidate.ruSni)) ProbeResult.Slow else ProbeResult.Dead
                        }
                    }
                    is MeasureOutcome.ConfigError -> {
                        stats.recordCoreError(outcome.code)
                        return ProbeResult.Dead
                    }
                    MeasureOutcome.Refused -> {
                        refusals++
                        stats.refused.incrementAndGet()
                        // Test at least two independent providers before giving up in case the exit
                        // node blocks or sinkholes only the first target domain.
                        if (successes == 0 && (refusals + resets) >= 2) return ProbeResult.Dead
                    }
                }
            }

            if (successes >= 1 && firstMatchedUrl != null) {
                return ProbeResult.Partial(FoundNode(profile, resolvedIp, firstMatchedUrl, bestDelay))
            }
            return if (hadTimeout) ProbeResult.Slow else ProbeResult.Dead
        }

        private suspend fun measure(config: String, url: String, timeoutMs: Long): MeasureOutcome {
            var acquired = false
            var submitted = false
            val answer = CompletableDeferred<MeasureOutcome>()
            try {
                val gotPermit = withTimeoutOrNull(timeoutMs) {
                    nativeGate.acquire()
                    acquired = true
                    true
                }
                if (gotPermit != true) return MeasureOutcome.Hung
                nativePool.execute {
                    val outcome = try {
                        val delay = Libv2ray.measureOutboundDelay(config, url)
                        if (delay >= 0) MeasureOutcome.Success(delay) else MeasureOutcome.Refused
                    } catch (exception: Exception) {
                        classifyError(exception.message.orEmpty())
                    } finally {
                        nativeGate.release()
                    }
                    answer.complete(outcome)
                }
                submitted = true
            } catch (_: Exception) {
                return MeasureOutcome.Refused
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
                "reset by peer" in text || "broken pipe" in text || "unexpected eof" in text || text.endsWith("eof") || ": eof" in text ->
                    MeasureOutcome.Reset
                else -> MeasureOutcome.Refused
            }
        }
    }

    companion object {
        /**
         * Independent HTTPS connectivity endpoints that serve valid TLS certificates and return
         * HTTP 204 or 200 with tiny bodies. (Note: www.msftconnecttest.com lacks a valid HTTPS cert
         * and is intentionally excluded.)
         */
        val PROBE_URLS = listOf(
            "https://www.gstatic.com/generate_204",
            "https://cp.cloudflare.com/generate_204",
            "https://captive.apple.com/hotspot-detect.html",
            "https://detectportal.firefox.com/success.txt",
            "https://www.google.com/generate_204",
        )
        private const val REQUIRED_SUCCESSES = 2
        private const val WORKERS = 8
        private const val RELAXED_WORKERS = 4
        private const val MAX_INFLIGHT_NATIVE = 14
        private const val TCP_PARALLELISM = 36
        private const val TCP_TIMEOUT_MS = 4_500
        private const val PREFERRED_BUDGET_MS = 22_000L
        // Libv2ray.measureOutboundDelay performs up to 2 sequential HTTP attempts (TLS timeout 6s,
        // client timeout 12s each), so timeouts must exceed a single slow handshake + round-trip.
        private const val FIRST_PROBE_TIMEOUT_MS = 14_000L
        private const val CONFIRM_PROBE_TIMEOUT_MS = 14_000L
        private const val RELAXED_PROBE_TIMEOUT_MS = 20_000L
        private const val PROVEN_BUDGET_MS = 50_000L
        private const val BACKUP_BUDGET_MS = 45_000L
        private const val RELAXED_LIMIT = 40
        private const val RELAXED_BUDGET_MS = 40_000L
    }
}
