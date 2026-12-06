package com.mikevpn.client.autoconnect

import android.content.Context
import com.google.gson.JsonParser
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
 * Loads the live community feed on every connect. The primary GitHub raw URL starts immediately;
 * CDN mirrors kick in either as soon as the primary fails or after a short grace period. The last
 * good copy on disk and a bundled snapshot serve as offline fallbacks.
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

    suspend fun load(): Result = withContext(Dispatchers.IO) {
        val localBest = listOfNotNull(cachedFeed(), bundledFeed())
            .maxWithOrNull(compareBy<Result> { it.generatedAt.orEmpty() })
        val live = liveFeed()
        when {
            live != null && localBest != null -> {
                val liveTs = live.generatedAt.orEmpty()
                val localTs = localBest.generatedAt.orEmpty()
                if (localTs.isNotEmpty() && liveTs.isNotEmpty() && localTs > liveTs) localBest else live
            }
            live != null -> live
            localBest != null -> localBest
            else -> Result(emptyList(), Source.BUNDLED)
        }
    }

    private suspend fun liveFeed(): Result? = coroutineScope {
        val answers = Channel<Pair<String, List<Candidate>>?>(MIRRORS.size)
        val primaryFailed = CompletableDeferred<Unit>()
        MIRRORS.forEachIndexed { index, url ->
            launch(Dispatchers.IO) {
                // Primary raw.githubusercontent.com is always freshest; mirrors launch immediately
                // if the primary fails, or after MIRROR_DELAY_MS if the primary is slow/throttled.
                if (index > 0) withTimeoutOrNull(MIRROR_DELAY_MS) { primaryFailed.await() }
                val body = runCatching { download(url) }.getOrNull()
                val parsed = body?.let { text -> runCatching { FeedParser.parse(text) }.getOrNull() }
                if (body != null && !parsed.isNullOrEmpty()) {
                    answers.send(body to parsed)
                } else {
                    if (index == 0) primaryFailed.complete(Unit)
                    answers.send(null)
                }
            }
        }
        var result: Result? = null
        for (index in MIRRORS.indices) {
            val answer = answers.receive()
            if (answer != null) {
                val ts = extractGeneratedAt(answer.first)
                result = Result(answer.second, Source.LIVE, ts)
                val existingTs = cachedFeed()?.generatedAt.orEmpty()
                if (existingTs.isEmpty() || ts.orEmpty() >= existingTs) {
                    runCatching { writeCache(answer.first) }
                }
                break
            }
        }
        coroutineContext[kotlinx.coroutines.Job]?.children?.forEach { it.cancel() }
        result
    }

    private fun extractGeneratedAt(body: String): String? = runCatching {
        JsonParser.parseString(body).asJsonObject.get("generated_at")?.takeIf { it.isJsonPrimitive }?.asString
    }.getOrNull()

    private fun writeCache(body: String) {
        val temporary = File(cacheFile.parentFile, "feed_cache.json.tmp")
        temporary.writeText(body)
        if (cacheFile.exists()) cacheFile.delete()
        temporary.renameTo(cacheFile)
    }

    private fun cachedFeed(): Result? {
        if (!cacheFile.isFile) return null
        val text = runCatching { cacheFile.readText() }.getOrNull() ?: return null
        val parsed = runCatching { FeedParser.parse(text) }.getOrNull()
        return parsed?.takeIf { it.isNotEmpty() }?.let { Result(it, Source.CACHE, extractGeneratedAt(text)) }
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
        connection.setRequestProperty("User-Agent", "MikeVPN-Android/3.3")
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
        private const val MIRROR_DELAY_MS = 2_000L
        private const val SEED_ASSET = "seed_nodes.json"
        private const val CONNECT_TIMEOUT_MS = 8_000
        private const val READ_TIMEOUT_MS = 14_000
        private const val MAX_FEED_BYTES = 12 * 1024 * 1024
    }
}
