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
            "Список (${loaded.source.labelRu}): всего ${loaded.candidates.size}, проверенных $verifiedCount, RU/WL $wlCount",
        )

        val preferred = vault.goodUris().mapNotNull { runCatching { VlessUriParser.parse(it) }.getOrNull() }
        val ordered = FeedParser.order(loaded.candidates, preferred, excluded)
        if (ordered.isEmpty()) {
            throw NoServerFoundException("Не осталось непроверенных серверов. Нажмите ещё раз, чтобы повторить.")
        }

        CoreEnv.ensureInitialised(appContext)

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
            withContext(dispatcher) {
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

        fun report(message: String) = onProgress(
            SearchProgress(message, stats.reachable.get(), stats.probed.get(), stats.total),
        )

        // Stage 1 — previously working servers on this phone (fast parallel reconnect).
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

        // Stage 2 — unified priority-ordered TCP -> Xray pipeline across ALL remaining candidates.
        // Fast-SYN-ACK Cloudflare edges never overtake RU-SNI / whitelist / Reality nodes, and
        // slow Go probes that succeed past SOFT_PROBE_TIMEOUT_MS still win via `result`.
        report("Ищем рабочий сервер")
        val found = runPrioritySearch(
            candidates = rest,
            tcpPool = tcpPool,
            runner = runner,
            dispatcher = dispatcher,
            stats = stats,
            onProgress = ::report,
        )
        if (found != null) {
            VariantDiagnostics.searchInfo("Найден сервер (${found.latencyMs} мс) · ${stats.summaryRu()}")
            return found
        }

        VariantDiagnostics.searchInfo("Поиск безуспешен · ${stats.summaryRu()}")
        throw NoServerFoundException(buildUserError(stats))
    }

    private fun buildUserError(stats: ProbeStats): String {
        if (stats.reachable.get() == 0) {
            return "Ни один сервер не ответил по сети (проверено ${stats.total}, источник: ${stats.feedSource.labelRu}). Проверьте интернет или отключите другой VPN."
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
            stats.timeout.get() > stats.reset.get() + stats.refused.get() ->
                "Серверы отвечают слишком медленно ($details). Попробуйте ещё раз или смените сеть (Wi-Fi / мобильная)."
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
            val remaining = AtomicInteger(head.size)
            head.forEach { candidate ->
                launch(dispatcher) {
                    val hit = resolveAndTcpConnect(candidate.profile, tcpPool)
                    if (hit != null && !result.isCompleted) {
                        stats.reachable.incrementAndGet()
                        runner.probe(candidate, hit.ip, SOFT_PROBE_TIMEOUT_MS, result)?.let(result::complete)
                        stats.probed.incrementAndGet()
                    }
                    if (remaining.decrementAndGet() == 0) result.complete(null)
                }
            }
            val winner = result.await()
            coroutineContext.cancelChildren()
            winner
        }
    }

    private suspend fun runPrioritySearch(
        candidates: List<Candidate>,
        tcpPool: java.util.concurrent.Executor,
        runner: ProbeRunner,
        dispatcher: CoroutineDispatcher,
        stats: ProbeStats,
        onProgress: (String) -> Unit,
    ): FoundNode? = withTimeoutOrNull(SEARCH_BUDGET_MS) {
        coroutineScope {
            val queue = PriorityBlockingQueue<ReachableCandidate>()
            val signal = Channel<Unit>(Channel.CONFLATED)
            val producerDone = AtomicBoolean(false)
            val highPriorityReady = AtomicInteger(0)
            val groupCounts = ConcurrentHashMap<String, AtomicInteger>()
            val result = CompletableDeferred<FoundNode?>()

            // Sort TCP scan order by static priority (non-CF RU-SNI & Reality first) so the best
            // candidates reach the priority queue in the very first few hundred milliseconds.
            val scanOrder = candidates.sortedBy { FeedParser.priorityBucket(it) }

            launch(dispatcher) {
                val gate = Semaphore(TCP_PARALLELISM)
                coroutineScope {
                    for (candidate in scanOrder) {
                        if (result.isCompleted) break
                        launch(dispatcher) {
                            gate.withPermit {
                                if (result.isCompleted) return@withPermit
                                val hit = resolveAndTcpConnect(candidate.profile, tcpPool)
                                if (hit != null && !result.isCompleted) {
                                    val bucket = FeedParser.priorityBucket(candidate, hit.ip)
                                    val groupKey = diversityKey(hit.ip, candidate.profile.serverName)
                                    val penalty = groupCounts
                                        .computeIfAbsent(groupKey) { AtomicInteger(0) }
                                        .getAndIncrement()
                                    queue.offer(ReachableCandidate(candidate, hit.ip, bucket, penalty, hit.rttMs))
                                    if (bucket <= 2) highPriorityReady.incrementAndGet()
                                    stats.reachable.incrementAndGet()
                                    onProgress(stageLabel(bucket, stats.probed.get()))
                                    signal.trySend(Unit)
                                }
                            }
                        }
                    }
                }
                producerDone.set(true)
                signal.close()
            }

            // Brief head-start so the first worker batch picks high-priority RU-SNI / Reality relays
            // instead of whatever arbitrary IP answered TCP SYN-ACK in 5 ms.
            val headStartEnd = System.currentTimeMillis() + HEAD_START_MS
            while (!result.isCompleted &&
                !producerDone.get() &&
                highPriorityReady.get() < WORKERS &&
                System.currentTimeMillis() < headStartEnd
            ) {
                delay(50L)
            }

            val workerJobs = List(WORKERS) {
                launch(dispatcher) {
                    while (!result.isCompleted) {
                        val item = queue.poll()
                        if (item == null) {
                            if (producerDone.get()) break
                            val recv = signal.receiveCatching()
                            if (recv.isClosed && queue.isEmpty()) break
                            continue
                        }
                        val label = stageLabel(item.bucket, stats.probed.get())
                        val found = runner.probe(item.candidate, item.resolvedIp, SOFT_PROBE_TIMEOUT_MS, result)
                        stats.probed.incrementAndGet()
                        onProgress(label)
                        if (found != null) {
                            result.complete(found)
                            break
                        }
                    }
                }
            }

            launch(dispatcher) {
                workerJobs.joinAll()
                // Brief grace period in case a slow Go probe that already passed TCP finishes just
                // after the last worker exited.
                if (!result.isCompleted) delay(LATE_GRACE_MS)
                result.complete(null)
            }

            val winner = result.await()
            coroutineContext.cancelChildren()
            winner
        }
    }

    private fun stageLabel(bucket: Int, probed: Int): String = when {
        probed == 0 -> "Проверяем доступность серверов"
        bucket <= 1 -> "Проверяем приоритетные RU/whitelist серверы"
        bucket <= 2 -> "Проверяем проверенные Reality-серверы"
        bucket <= 3 -> "Проверяем резервные RU-серверы"
        bucket <= 5 -> "Проверяем TLS-серверы"
        bucket <= 7 -> "Проверяем резервные серверы"
        else -> "Проверяем дополнительные CDN-серверы"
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
    ): TcpHit? {
        val answer = CompletableDeferred<TcpHit?>()
        val host = profile.server.removePrefix("[").removeSuffix("]")
        try {
            tcpPool.execute {
                val hit = try {
                    val addresses = InetAddress.getAllByName(host)
                        .filterNot { it.isAnyLocalAddress || it.isLoopbackAddress || it.isMulticastAddress }
                        .sortedBy { if (it is Inet4Address) 0 else 1 }
                        .take(2)
                    var connected: TcpHit? = null
                    for (addr in addresses) {
                        val started = System.nanoTime()
                        try {
                            Socket().use { socket ->
                                socket.tcpNoDelay = true
                                socket.connect(InetSocketAddress(addr, profile.port), TCP_TIMEOUT_MS)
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
        return withTimeoutOrNull(TCP_TIMEOUT_MS + 1_000L) { answer.await() }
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
     * Any successful completion writes straight into [winnerSink], so even a slow node that answers
     * after the coroutine moved past [timeoutMs] is immediately promoted as a working winner.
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
            winnerSink: CompletableDeferred<FoundNode?>,
        ): FoundNode? {
            if (winnerSink.isCompleted) return null
            val profile = candidate.profile
            val config = runCatching { XrayConfigBuilder.buildProbeConfig(profile, resolvedIp) }.getOrNull()
            if (config == null) {
                stats.recordCoreError("build")
                return null
            }

            val primaryUrl = PROBE_URLS[0]
            when (val first = measure(profile, resolvedIp, config, primaryUrl, timeoutMs, winnerSink)) {
                is MeasureOutcome.Success ->
                    return FoundNode(profile, resolvedIp, primaryUrl, first.delayMs)
                MeasureOutcome.UrlBlocked -> {
                    stats.urlBlocked.incrementAndGet()
                    // Outer VLESS tunnel already reached the internet; try alternative endpoints.
                    for (altUrl in PROBE_URLS.drop(1)) {
                        if (winnerSink.isCompleted) return null
                        when (val alt = measure(profile, resolvedIp, config, altUrl, timeoutMs, winnerSink)) {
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
                    // Only retry on an independent provider (DigiCert root CA) if the error could be
                    // endpoint-specific (missing GTS root CA or exit-node blocking gstatic DNS).
                    if ((first.code == "x509" || first.code == "dns") && !winnerSink.isCompleted) {
                        val altUrl = PROBE_URLS[1]
                        when (val alt = measure(profile, resolvedIp, config, altUrl, timeoutMs, winnerSink)) {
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
            winnerSink: CompletableDeferred<FoundNode?>,
        ): MeasureOutcome {
            if (winnerSink.isCompleted) return MeasureOutcome.Hung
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
                if (winnerSink.isCompleted) return MeasureOutcome.Hung
                nativePool.execute {
                    val outcome = try {
                        if (winnerSink.isCompleted) {
                            MeasureOutcome.Hung
                        } else {
                            val delay = Libv2ray.measureOutboundDelay(config, url)
                            if (delay >= 0) {
                                winnerSink.complete(FoundNode(profile, resolvedIp, url, delay))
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
        private const val HEAD_START_MS = 700L
        private const val PERMIT_WAIT_MS = 18_000L
        // Soft per-worker deadline; Go continues up to its own timeout and still wins via winnerSink
        // if the relay answers slowly (e.g. 10-20s over congested LTE).
        private const val SOFT_PROBE_TIMEOUT_MS = 9_000L
        private const val PREFERRED_BUDGET_MS = 16_000L
        private const val SEARCH_BUDGET_MS = 105_000L
        private const val LATE_GRACE_MS = 2_500L
    }
}
