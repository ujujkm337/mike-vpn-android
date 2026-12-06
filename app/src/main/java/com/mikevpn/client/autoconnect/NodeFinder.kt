package com.mikevpn.client.autoconnect

import android.content.Context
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

internal class NoServerFoundException(message: String) : Exception(message)

/**
 * Finds a VLESS link that really carries traffic on *this* phone and network.
 *
 * 1. Fresh community feed (parallel mirrors, cache and bundled snapshot as offline fallbacks).
 * 2. Links that worked last time are probed first - a reconnect usually takes a second or two.
 * 3. Everything else goes through a fast TCP reachability filter (fastest answer first) that feeds a
 *    pool of workers. Each worker boots a private Xray instance with the very same outbound the real
 *    tunnel will use and fetches HTTPS test pages through it (Libv2ray.measureOutboundDelay). A link is
 *    accepted only after at least two different HTTPS endpoints answered through it.
 */
internal class NodeFinder(context: Context) {
    private val appContext = context.applicationContext
    private val feed = NodeFeed(appContext)
    private val vault = ProfileVault(appContext)

    /** @param excluded link identities that already failed in this session. */
    suspend fun find(excluded: Set<String>, onProgress: (SearchProgress) -> Unit): VlessProfile {
        onProgress(SearchProgress("Загружаем свежий список серверов"))
        val loaded = feed.load()
        if (loaded.candidates.isEmpty()) {
            throw NoServerFoundException("Не удалось получить список серверов. Проверьте интернет.")
        }
        CoreEnv.ensureInitialised(appContext)

        val preferred = vault.goodUris().mapNotNull { runCatching { VlessUriParser.parse(it) }.getOrNull() }
        val ordered = FeedParser.order(loaded.candidates, preferred, excluded)
        if (ordered.isEmpty()) throw NoServerFoundException("Нет подходящих серверов. Попробуйте ещё раз.")

        val pool = Executors.newCachedThreadPool { runnable ->
            Thread(runnable, "mikevpn-probe").apply { isDaemon = true }
        }
        val dispatcher = pool.asCoroutineDispatcher()
        try {
            return withContext(dispatcher) { search(ordered, preferred, excluded, pool, dispatcher, onProgress) }
        } finally {
            pool.shutdown()
        }
    }

    private suspend fun search(
        ordered: List<Candidate>,
        preferred: List<VlessProfile>,
        excluded: Set<String>,
        pool: java.util.concurrent.Executor,
        dispatcher: CoroutineDispatcher,
        onProgress: (SearchProgress) -> Unit,
    ): VlessProfile {
        val probeRunner = ProbeRunner(pool)

        // Stage 1 - links that worked on this phone before.
        val preferredIds = preferred.map(FeedParser::identity).toSet()
        val head = ordered.filter { FeedParser.identity(it.profile) in preferredIds }
        if (head.isNotEmpty()) {
            onProgress(SearchProgress("Проверяем последний рабочий сервер", total = ordered.size))
            val verified = firstVerified(head.map { it.profile }, probeRunner, parallelism = 3)
            if (verified != null) return verified
            head.forEach { candidate ->
                val stored = preferred.firstOrNull { FeedParser.identity(it) == FeedParser.identity(candidate.profile) }
                if (stored != null) vault.forgetGoodUri(stored.originalUri)
            }
        }

        val rest = ordered.filter { FeedParser.identity(it.profile) !in preferredIds }
        if (rest.isEmpty()) throw NoServerFoundException("Нет подходящих серверов. Попробуйте ещё раз.")
        val total = rest.size
        val reachableCount = AtomicInteger(0)
        val probedCount = AtomicInteger(0)
        val slowQueue = ConcurrentLinkedQueue<Candidate>()
        fun report(message: String) = onProgress(
            SearchProgress(message, reachableCount.get(), probedCount.get(), total),
        )

        // Stage 2 - links the feed indexer already pushed real HTTPS traffic through (fastest first).
        // They skip the TCP filter: a single probe is as cheap as the filter itself.
        val proven = rest.filter { it.verified }.take(PROVEN_LIMIT)
        if (proven.isNotEmpty()) {
            report("Проверяем подтверждённые серверы")
            val found = withTimeoutOrNull(PROVEN_BUDGET_MS) {
                runPool(proven, probeRunner, dispatcher, WORKERS, relaxed = false, slowQueue) { ok ->
                    probedCount.incrementAndGet()
                    if (!ok) report("Проверяем подтверждённые серверы")
                }
            }
            if (found != null) return found
        }

        // Stage 3 - broad search: TCP filter (fastest answer first) feeding the worker pool.
        val others = rest.filter { !it.verified }
        report("Ищем рабочий сервер")
        var winner: VlessProfile? = null
        if (others.isNotEmpty()) {
            winner = withTimeoutOrNull(SEARCH_BUDGET_MS) {
                coroutineScope {
                    val reachable = Channel<Candidate>(Channel.UNLIMITED)
                    val result = CompletableDeferred<VlessProfile?>()

                    launch(dispatcher) {
                        val gate = Semaphore(TCP_PARALLELISM)
                        coroutineScope {
                            others.forEach { candidate ->
                                launch(dispatcher) {
                                    gate.withPermit {
                                        val ok = isTcpReachable(candidate.profile, pool)
                                        if (ok) {
                                            reachableCount.incrementAndGet()
                                            reachable.send(candidate)
                                        }
                                    }
                                }
                            }
                        }
                        reachable.close()
                    }

                    val workers = List(WORKERS) {
                        launch(dispatcher) {
                            for (candidate in reachable) {
                                if (result.isCompleted) break
                                val verdict = probeRunner.probe(candidate.profile, relaxed = false)
                                probedCount.incrementAndGet()
                                report("Проверяем серверы")
                                if (verdict == Verdict.OK) {
                                    result.complete(candidate.profile)
                                    break
                                }
                                if (verdict == Verdict.SLOW) slowQueue.add(candidate)
                            }
                        }
                    }
                    launch(dispatcher) {
                        workers.joinAll()
                        result.complete(null)
                    }
                    val found = result.await()
                    coroutineContext.cancelChildren()
                    found
                }
            }
        }
        if (winner != null) return winner

        // Stage 4 - last chance: slow-but-alive servers get longer timeouts and a single success is
        // enough. The running tunnel is verified again afterwards, so a weak pick is still safe.
        val slow = slowQueue.toList().take(RELAXED_LIMIT)
        if (slow.isNotEmpty()) {
            report("Проверяем медленные серверы")
            val found = withTimeoutOrNull(RELAXED_BUDGET_MS) {
                runPool(slow, probeRunner, dispatcher, WORKERS, relaxed = true, null) { _ ->
                    probedCount.incrementAndGet()
                    report("Проверяем медленные серверы")
                }
            }
            if (found != null) return found
        }
        throw NoServerFoundException(
            if (reachableCount.get() == 0 && proven.isEmpty()) {
                "Нет связи с серверами. Проверьте интернет и попробуйте ещё раз."
            } else {
                "Сейчас не нашлось рабочего сервера. Нажмите ещё раз - список обновляется каждые полчаса."
            },
        )
    }

    /** Probes [candidates] in order with [parallelism] workers; returns the first accepted profile. */
    private suspend fun runPool(
        candidates: List<Candidate>,
        runner: ProbeRunner,
        dispatcher: CoroutineDispatcher,
        parallelism: Int,
        relaxed: Boolean,
        slowSink: ConcurrentLinkedQueue<Candidate>?,
        onDone: (Boolean) -> Unit,
    ): VlessProfile? = coroutineScope {
        val result = CompletableDeferred<VlessProfile?>()
        val queue = ConcurrentLinkedQueue(candidates)
        val workers = List(parallelism) {
            launch(dispatcher) {
                while (!result.isCompleted) {
                    val candidate = queue.poll() ?: break
                    val verdict = runner.probe(candidate.profile, relaxed)
                    onDone(verdict == Verdict.OK)
                    if (verdict == Verdict.OK) {
                        result.complete(candidate.profile)
                        break
                    }
                    if (verdict == Verdict.SLOW) slowSink?.add(candidate)
                }
            }
        }
        launch(dispatcher) {
            workers.joinAll()
            result.complete(null)
        }
        val found = result.await()
        coroutineContext.cancelChildren()
        found
    }

    private suspend fun firstVerified(
        profiles: List<VlessProfile>,
        runner: ProbeRunner,
        parallelism: Int,
    ): VlessProfile? = coroutineScope {
        val result = CompletableDeferred<VlessProfile?>()
        val gate = Semaphore(parallelism)
        val remaining = AtomicInteger(profiles.size)
        profiles.forEach { profile ->
            launch {
                // Links that worked before get the patient treatment: one success is enough.
                val ok = gate.withPermit { if (result.isCompleted) false else runner.probe(profile, relaxed = true) == Verdict.OK }
                if (ok) result.complete(profile)
                if (remaining.decrementAndGet() == 0) result.complete(null)
            }
        }
        val found = result.await()
        coroutineContext.cancelChildren()
        found
    }

    /**
     * Blocking connect (and DNS resolution) runs on the probe pool; the caller only waits for the
     * answer, so cancelling the search never has to wait for a slow resolver or socket.
     */
    private suspend fun isTcpReachable(profile: VlessProfile, pool: java.util.concurrent.Executor): Boolean {
        val answer = CompletableDeferred<Boolean>()
        pool.execute {
            answer.complete(
                try {
                    Socket().use { socket ->
                        socket.tcpNoDelay = true
                        socket.connect(InetSocketAddress(profile.server, profile.port), TCP_TIMEOUT_MS)
                    }
                    true
                } catch (_: Exception) {
                    false
                },
            )
        }
        return withTimeoutOrNull(TCP_TIMEOUT_MS + 1_500L) { answer.await() } ?: false
    }

    internal enum class Verdict { OK, SLOW, DEAD }

    /**
     * Runs Libv2ray.measureOutboundDelay on a detached thread so a hung server can be abandoned
     * after a timeout without blocking the search (the native call itself cannot be interrupted).
     */
    private class ProbeRunner(private val executor: java.util.concurrent.Executor) {
        private sealed interface Outcome {
            data object Success : Outcome
            data object Hung : Outcome
            data object Refused : Outcome
        }

        /**
         * Strict mode needs two different HTTPS endpoints to answer. Relaxed mode (slow servers, links
         * that worked before) uses longer timeouts and accepts a single answer.
         * SLOW = alive but unproven (timeouts or one answer); DEAD = refused/failed outright.
         */
        suspend fun probe(profile: VlessProfile, relaxed: Boolean): Verdict {
            val config = runCatching { XrayConfigBuilder.buildProbeConfig(profile) }.getOrNull() ?: return Verdict.DEAD
            val required = if (relaxed) 1 else REQUIRED_SUCCESSES
            var successes = 0
            var failures = 0
            var slow = false
            for ((index, url) in PROBE_URLS.withIndex()) {
                val timeout = when {
                    relaxed -> RELAXED_PROBE_TIMEOUT_MS
                    index == 0 -> FIRST_PROBE_TIMEOUT_MS
                    else -> NEXT_PROBE_TIMEOUT_MS
                }
                when (measure(config, url, timeout)) {
                    Outcome.Success -> successes++
                    Outcome.Hung -> {
                        slow = true
                        failures++
                        // A server that hangs on the very first strict request is too slow for now.
                        if (index == 0 && !relaxed) return Verdict.SLOW
                    }
                    Outcome.Refused -> failures++
                }
                if (successes >= required) return Verdict.OK
                if (failures > PROBE_URLS.size - required) break
            }
            return if (slow || successes > 0) Verdict.SLOW else Verdict.DEAD
        }

        private suspend fun measure(config: String, url: String, timeoutMs: Long): Outcome {
            val answer = CompletableDeferred<Outcome>()
            executor.execute {
                val outcome = try {
                    val delay = Libv2ray.measureOutboundDelay(config, url)
                    if (delay >= 0) Outcome.Success else Outcome.Refused
                } catch (exception: Exception) {
                    val text = exception.message.orEmpty().lowercase()
                    if ("deadline" in text || "timeout" in text || "timed out" in text) Outcome.Hung else Outcome.Refused
                }
                answer.complete(outcome)
            }
            return withTimeoutOrNull(timeoutMs) { answer.await() } ?: Outcome.Hung
        }
    }

    companion object {
        /** HTTPS endpoints that answer 204/200 quickly from almost any network. */
        val PROBE_URLS = listOf(
            "https://www.gstatic.com/generate_204",
            "https://cp.cloudflare.com/generate_204",
            "https://www.google.com/generate_204",
            "https://www.msftconnecttest.com/connecttest.txt",
        )
        private const val REQUIRED_SUCCESSES = 2
        private const val WORKERS = 12
        private const val TCP_PARALLELISM = 96
        private const val TCP_TIMEOUT_MS = 3_500
        private const val FIRST_PROBE_TIMEOUT_MS = 8_000L
        private const val NEXT_PROBE_TIMEOUT_MS = 6_000L
        private const val RELAXED_PROBE_TIMEOUT_MS = 12_000L
        private const val PROVEN_LIMIT = 80
        private const val PROVEN_BUDGET_MS = 30_000L
        private const val SEARCH_BUDGET_MS = 60_000L
        private const val RELAXED_LIMIT = 40
        private const val RELAXED_BUDGET_MS = 35_000L
    }
}
