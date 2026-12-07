package com.mikevpn.client.autoconnect

import android.content.Context
import com.google.gson.JsonParser
import com.mikevpn.client.BuildConfig
import com.mikevpn.client.data.CommunityFeedRepository
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import javax.net.ssl.HttpsURLConnection

/**
 * Loads the live community feed on connect with an in-memory short TTL cache, automatic CDN mirror
 * failover, and strict anti-downgrade protection against stale mirror caches. In whitelist-bypass
 * mode uses a tighter live-fetch deadline so blocked GitHub/CDN hosts fall back swiftly to the
 * local/bundled snapshot rich in curated RU-whitelist relays.
 */
internal class NodeFeed(context: Context) {
    private val appContext = context.applicationContext
    private val cacheFile = File(appContext.filesDir, "feed_cache.json")

    enum class Source(val labelRu: String) {
        LIVE("онлайн"),
        CACHE("кэш"),
        BUNDLED("встроенный"),
    }

    data class Result(
        val candidates: List<Candidate>,
        val source: Source,
        val generatedAt: String? = null,
    )

    private data class MirrorAnswer(
        val index: Int,
        val body: String,
        val parsed: List<Candidate>,
        val generatedAt: String?,
    )

    suspend fun load(
        forceRefresh: Boolean = false,
        fastFallback: Boolean = false,
    ): Result = withContext(Dispatchers.IO) {
        if (!forceRefresh) {
            val cached = memoryCache
            if (cached != null &&
                System.currentTimeMillis() - cached.first < MEMORY_CACHE_TTL_MS &&
                cached.second.candidates.isNotEmpty()
            ) {
                return@withContext cached.second
            }
        }

        val localBest = listOfNotNull(cachedFeed(), bundledFeed())
            .maxWithOrNull(compareBy<Result> { it.generatedAt.orEmpty() })
        val liveBudget = if (fastFallback) WHITELIST_LIVE_TIMEOUT_MS else NORMAL_LIVE_TIMEOUT_MS
        val live = withTimeoutOrNull(liveBudget) {
            liveFeed(localBest?.generatedAt.orEmpty())
        }
        val chosen = when {
            live != null && localBest != null -> {
                val liveTs = live.generatedAt.orEmpty()
                val localTs = localBest.generatedAt.orEmpty()
                if (localTs.isNotEmpty() && liveTs.isNotEmpty() && localTs > liveTs) localBest else live
            }
            live != null -> live
            localBest != null -> localBest
            else -> Result(emptyList(), Source.BUNDLED)
        }
        if (chosen.candidates.isNotEmpty()) {
            memoryCache = System.currentTimeMillis() to chosen
        }
        chosen
    }

    private suspend fun liveFeed(localTs: String): Result? = coroutineScope {
        val answers = Channel<MirrorAnswer?>(MIRRORS.size)
        val primaryDone = CompletableDeferred<Unit>()
        MIRRORS.forEachIndexed { index, url ->
            launch(Dispatchers.IO) {
                if (index > 0) withTimeoutOrNull(MIRROR_DELAY_MS) { primaryDone.await() }
                val body = runCatching { download(url) }.getOrNull()
                val parsed = body?.let { text -> runCatching { FeedParser.parse(text) }.getOrNull() }
                if (body != null && !parsed.isNullOrEmpty()) {
                    val ts = extractGeneratedAt(body)
                    if (index == 0) primaryDone.complete(Unit)
                    answers.send(MirrorAnswer(index, body, parsed, ts))
                } else {
                    if (index == 0) primaryDone.complete(Unit)
                    answers.send(null)
                }
            }
        }

        var best: MirrorAnswer? = null
        var received = 0
        while (received < MIRRORS.size) {
            val answer = if (best != null && !primaryDone.isCompleted) {
                // Got a mirror reply older than our local copy; give primary raw URL a short grace.
                withTimeoutOrNull(PRIMARY_GRACE_MS) { answers.receive() } ?: break
            } else {
                answers.receive()
            }
            received++
            if (answer != null) {
                val prev = best
                if (prev == null || answer.generatedAt.orEmpty() > prev.generatedAt.orEmpty()) {
                    best = answer
                }
                val isPrimary = answer.index == 0
                val isNewerOrFresh = localTs.isEmpty() || answer.generatedAt.orEmpty() >= localTs
                if (isPrimary || isNewerOrFresh || primaryDone.isCompleted) {
                    break
                }
            }
        }
        coroutineContext[kotlinx.coroutines.Job]?.children?.forEach { it.cancel() }

        best?.let { winner ->
            val existingTs = cachedFeed()?.generatedAt.orEmpty()
            if (existingTs.isEmpty() || winner.generatedAt.orEmpty() >= existingTs) {
                runCatching { writeCache(winner.body) }
            }
            Result(winner.parsed, Source.LIVE, winner.generatedAt)
        }
    }

    private fun extractGeneratedAt(body: String): String? = runCatching {
        JsonParser.parseString(body).asJsonObject.get("generated_at")?.takeIf { it.isJsonPrimitive }?.asString
    }.getOrNull()

    private fun writeCache(body: String) {
        synchronized(cacheFileLock) {
            val temporary = File(cacheFile.parentFile, "feed_cache.json.tmp")
            temporary.writeText(body)
            if (cacheFile.exists()) cacheFile.delete()
            temporary.renameTo(cacheFile)
        }
    }

    private fun cachedFeed(): Result? = synchronized(cacheFileLock) {
        if (!cacheFile.isFile) return null
        val text = runCatching { cacheFile.readText() }.getOrNull() ?: return null
        val parsed = runCatching { FeedParser.parse(text) }.getOrNull()
        parsed?.takeIf { it.isNotEmpty() }?.let { Result(it, Source.CACHE, extractGeneratedAt(text)) }
    }

    private fun bundledFeed(): Result? {
        val text = runCatching {
            appContext.assets.open(SEED_ASSET).bufferedReader().use { it.readText() }
        }.getOrNull() ?: return null
        val parsed = runCatching { FeedParser.parse(text) }.getOrNull()
        return parsed?.takeIf { it.isNotEmpty() }?.let { Result(it, Source.BUNDLED, extractGeneratedAt(text)) }
    }

    private fun download(address: String): String {
        val connection = URL(address).openConnection() as HttpsURLConnection
        connection.connectTimeout = CONNECT_TIMEOUT_MS
        connection.readTimeout = READ_TIMEOUT_MS
        connection.instanceFollowRedirects = true
        connection.setRequestProperty("Accept", "application/json")
        connection.setRequestProperty("User-Agent", "MikeVPN-Android/${BuildConfig.VERSION_NAME}")
        try {
            check(connection.responseCode == HttpURLConnection.HTTP_OK) { "feed unavailable" }
            check(connection.url.protocol.equals("https", ignoreCase = true)) { "unsafe redirect" }
            val output = ByteArrayOutputStream()
            val buffer = ByteArray(16 * 1024)
            var total = 0
            connection.inputStream.use { input ->
                while (true) {
                    val count = input.read(buffer)
                    if (count < 0) break
                    total += count
                    require(total <= MAX_FEED_BYTES) { "feed too large" }
                    output.write(buffer, 0, count)
                }
            }
            return output.toString(Charsets.UTF_8.name())
        } finally {
            connection.disconnect()
        }
    }

    companion object {
        private val MIRRORS = listOf(
            CommunityFeedRepository.FEED_URL,
            "https://raw.githack.com/ujujkm337/mike-vpn-vless-index/main/vless_feed/public/nodes.json",
            "https://cdn.jsdelivr.net/gh/ujujkm337/mike-vpn-vless-index@main/vless_feed/public/nodes.json",
            "https://gcore.jsdelivr.net/gh/ujujkm337/mike-vpn-vless-index@main/vless_feed/public/nodes.json",
            "https://fastly.jsdelivr.net/gh/ujujkm337/mike-vpn-vless-index@main/vless_feed/public/nodes.json",
        )
        private val cacheFileLock = Any()

        @Volatile
        private var memoryCache: Pair<Long, Result>? = null

        private const val MEMORY_CACHE_TTL_MS = 2L * 60L * 1_000L
        private const val MIRROR_DELAY_MS = 2_400L
        private const val PRIMARY_GRACE_MS = 2_000L
        private const val NORMAL_LIVE_TIMEOUT_MS = 8_000L
        private const val WHITELIST_LIVE_TIMEOUT_MS = 4_000L
        private const val SEED_ASSET = "seed_nodes.json"
        private const val CONNECT_TIMEOUT_MS = 5_000
        private const val READ_TIMEOUT_MS = 9_000
        private const val MAX_FEED_BYTES = 14 * 1024 * 1024
    }
}
