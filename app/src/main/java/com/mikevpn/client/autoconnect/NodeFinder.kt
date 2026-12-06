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

        // Stage 1 - links that worked before.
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

        // Stage 2 - broad search.
        val rest = ordered.filter { FeedParser.identity(it.profile) !in preferredIds }
        if (rest.isEmpty()) throw NoServerFoundException("Нет подходящих серверов. Попробуйте ещё раз.")
        val total = rest.size
        val tcpDone = AtomicInteger(0)
        val reachableCount = AtomicInteger(0)
        val probedCount = AtomicInteger(0)
        fun report(message: String) = onProgress(
            SearchProgress(message, reachableCount.get(), probedCount.get(), total),
        )
        report("Ищем рабочий сервер")

        val winner = withTimeoutOrNull(SEARCH_BUDGET_MS) {
            coroutineScope {
                val reachable = Channel<Candidate>(Channel.UNLIMITED)
                val result = CompletableDeferred<VlessProfile?>()

                launch(dispatcher) {
                    val gate = Semaphore(TCP_PARALLELISM)
                    coroutineScope {
                        rest.forEach { candidate ->
                            launch(dispatcher) {
                                gate.withPermit {
                                    val ok = isTcpReachable(candidate.profile, pool)
                                    tcpDone.incrementAndGet()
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
                            val ok = probeRunner.probe(candidate.profile)
                            probedCount.incrementAndGet()
                            report("Проверяем серверы")
                            if (ok) {
                                result.complete(candidate.profile)
                                break
                            }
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
        return winner ?: throw NoServerFoundException(
            if (reachableCount.get() == 0) {
                "Нет связи с серверами. Проверьте интернет и попробуйте ещё раз."
            } else {
                "Сейчас не нашлось рабочего сервера. Нажмите ещё раз - список обновляется постоянно."
            },
        )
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
                val ok = gate.withPermit { if (result.isCompleted) false else runner.probe(profile) }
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

        suspend fun probe(profile: VlessProfile): Boolean {
            val config = runCatching { XrayConfigBuilder.buildProbeConfig(profile) }.getOrNull() ?: return false
            var successes = 0
            var failures = 0
            for ((index, url) in PROBE_URLS.withIndex()) {
                val timeout = if (index == 0) FIRST_PROBE_TIMEOUT_MS else NEXT_PROBE_TIMEOUT_MS
                when (measure(config, url, timeout)) {
                    Outcome.Success -> successes++
                    // A server that hangs on the first request is dead for our purposes.
                    Outcome.Hung -> if (index == 0) return false else failures++
                    Outcome.Refused -> failures++
                }
                if (successes >= REQUIRED_SUCCESSES) return true
                if (failures >= 2) return false
            }
            return false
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
        private const val WORKERS = 8
        private const val TCP_PARALLELISM = 64
        private const val TCP_TIMEOUT_MS = 2_500
        private const val FIRST_PROBE_TIMEOUT_MS = 6_000L
        private const val NEXT_PROBE_TIMEOUT_MS = 5_000L
        private const val SEARCH_BUDGET_MS = 55_000L
    }
}
