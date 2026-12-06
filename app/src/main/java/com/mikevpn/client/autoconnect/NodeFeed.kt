package com.mikevpn.client.autoconnect

import android.content.Context
import com.mikevpn.client.data.CommunityFeedRepository
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import javax.net.ssl.HttpsURLConnection

/**
 * Loads the live community feed on every connect. All mirrors are raced in parallel and the first
 * valid answer wins; the last good copy on disk and a bundled snapshot are only offline fallbacks.
 */
internal class NodeFeed(context: Context) {
    private val appContext = context.applicationContext
    private val cacheFile = File(appContext.filesDir, "feed_cache.json")

    enum class Source { LIVE, CACHE, BUNDLED }

    data class Result(val candidates: List<Candidate>, val source: Source)

    suspend fun load(): Result = withContext(Dispatchers.IO) {
        liveFeed()?.let { return@withContext it }
        cachedFeed()?.let { return@withContext it }
        bundledFeed()?.let { return@withContext it }
        Result(emptyList(), Source.BUNDLED)
    }

    private suspend fun liveFeed(): Result? = coroutineScope {
        val answers = Channel<Pair<String, List<Candidate>>?>(MIRRORS.size)
        MIRRORS.forEachIndexed { index, url ->
            launch(Dispatchers.IO) {
                // The primary (raw.githubusercontent) is always fresher than the CDN mirrors, which may
                // serve a cached copy for hours. Mirrors only start if the primary is slow or down.
                if (index > 0) delay(MIRROR_DELAY_MS)
                val body = runCatching { download(url) }.getOrNull()
                val parsed = body?.let { text -> runCatching { FeedParser.parse(text) }.getOrNull() }
                answers.send(if (body != null && !parsed.isNullOrEmpty()) body to parsed else null)
            }
        }
        var result: Result? = null
        for (index in MIRRORS.indices) {
            val answer = answers.receive()
            if (answer != null) {
                result = Result(answer.second, Source.LIVE)
                runCatching { writeCache(answer.first) }
                break
            }
        }
        // Remaining mirror requests are no longer needed once one has answered.
        coroutineContext[kotlinx.coroutines.Job]?.children?.forEach { it.cancel() }
        result
    }

    private fun writeCache(body: String) {
        val temporary = File(cacheFile.parentFile, "feed_cache.json.tmp")
        temporary.writeText(body)
        if (cacheFile.exists()) cacheFile.delete()
        temporary.renameTo(cacheFile)
    }

    private fun cachedFeed(): Result? {
        if (!cacheFile.isFile) return null
        val parsed = runCatching { FeedParser.parse(cacheFile.readText()) }.getOrNull()
        return parsed?.takeIf { it.isNotEmpty() }?.let { Result(it, Source.CACHE) }
    }

    private fun bundledFeed(): Result? {
        val parsed = runCatching {
            FeedParser.parse(appContext.assets.open(SEED_ASSET).bufferedReader().use { it.readText() })
        }.getOrNull()
        return parsed?.takeIf { it.isNotEmpty() }?.let { Result(it, Source.BUNDLED) }
    }

    private fun download(address: String): String {
        val connection = URL(address).openConnection() as HttpsURLConnection
        connection.connectTimeout = CONNECT_TIMEOUT_MS
        connection.readTimeout = READ_TIMEOUT_MS
        connection.instanceFollowRedirects = true
        connection.setRequestProperty("Accept", "application/json")
        connection.setRequestProperty("User-Agent", "MikeVPN-Android/3.2")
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
            "https://cdn.jsdelivr.net/gh/ujujkm337/mike-vpn-vless-index@main/vless_feed/public/nodes.json",
            "https://fastly.jsdelivr.net/gh/ujujkm337/mike-vpn-vless-index@main/vless_feed/public/nodes.json",
        )
        private const val MIRROR_DELAY_MS = 2_500L
        private const val SEED_ASSET = "seed_nodes.json"
        private const val CONNECT_TIMEOUT_MS = 6_000
        private const val READ_TIMEOUT_MS = 10_000
        private const val MAX_FEED_BYTES = 8 * 1024 * 1024
    }
}
