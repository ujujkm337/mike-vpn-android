package com.mikevpn.client.adblock

import android.content.Context
import com.mikevpn.client.BuildConfig
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.URL
import javax.net.ssl.HttpsURLConnection

/** Runtime-only HaGeZi download; the GPL-3.0 list is not bundled/redistributed by the APK. */
class HaGeZiBlocklistRepository(context: Context) {
    private val appContext = context.applicationContext
    private val directory = File(appContext.filesDir, "blocklists")
    private val listFile = File(directory, "hagezi-multi-normal.txt")
    private val prefs = appContext.getSharedPreferences("mikevpn_blocklists", Context.MODE_PRIVATE)

    data class Snapshot(
        val domains: Set<String>,
        val lastSuccessfulUpdateMillis: Long,
        val isStale: Boolean,
        val error: String? = null,
        val fromCache: Boolean = false,
    )

    fun load(refreshIfDue: Boolean = true): Snapshot = synchronized(repoLock) {
        val lastUpdated = prefs.getLong(KEY_UPDATED_AT, 0L)
        val due = System.currentTimeMillis() - lastUpdated >= UPDATE_INTERVAL_MS
        val inMemory = memoryCache?.takeIf { it.first == lastUpdated && it.second.isNotEmpty() }?.second
        val cached = inMemory ?: parseCache()?.also { parsed ->
            if (lastUpdated > 0L) memoryCache = lastUpdated to parsed
        }
        if (!refreshIfDue || !due) {
            return if (cached != null) {
                Snapshot(cached, lastUpdated, isStale = due, fromCache = true)
            } else {
                Snapshot(emptySet(), 0L, isStale = true, error = "Список блокировки рекламы пока не загружен")
            }
        }

        return try {
            val downloaded = downloadAndParseFromMirrors()
            directory.mkdirs()
            val temporary = File(directory, "hagezi-multi-normal.tmp")
            temporary.writeText(downloaded.first, Charsets.UTF_8)
            check(!listFile.exists() || listFile.delete()) { "Could not replace cached blocklist" }
            check(temporary.renameTo(listFile)) { "Could not save cached blocklist" }
            val now = System.currentTimeMillis()
            prefs.edit().putLong(KEY_UPDATED_AT, now).apply()
            memoryCache = now to downloaded.second
            Snapshot(downloaded.second, now, isStale = false)
        } catch (_: Exception) {
            if (cached != null) {
                Snapshot(cached, lastUpdated, isStale = true, error = "Используется сохранённый список рекламы", fromCache = true)
            } else {
                Snapshot(emptySet(), 0L, isStale = true, error = "Не удалось загрузить список рекламы")
            }
        }
    }

    private fun parseCache(): Set<String>? {
        if (!listFile.isFile || listFile.length() !in 1..MAX_LIST_BYTES.toLong()) return null
        return runCatching { HostsListParser.parse(listFile.readText(Charsets.UTF_8)).domains }
            .getOrNull()?.takeIf { it.size >= MIN_EXPECTED_ENTRIES }
    }

    private fun downloadAndParseFromMirrors(): Pair<String, Set<String>> {
        var lastError: Exception? = null
        for (url in MIRRORS) {
            try {
                return downloadAndParse(url)
            } catch (exc: Exception) {
                lastError = exc
            }
        }
        throw lastError ?: IllegalStateException("Blocklist update failed")
    }

    private fun downloadAndParse(url: String): Pair<String, Set<String>> {
        val connection = URL(url).openConnection() as HttpsURLConnection
        connection.connectTimeout = CONNECT_TIMEOUT_MS
        connection.readTimeout = READ_TIMEOUT_MS
        connection.instanceFollowRedirects = true
        connection.setRequestProperty("User-Agent", "MikeVPN-Android/${BuildConfig.VERSION_NAME}")
        connection.setRequestProperty("Accept", "text/plain")
        try {
            check(connection.responseCode == HttpsURLConnection.HTTP_OK) { "Blocklist update failed" }
            check(connection.url.protocol.equals("https", ignoreCase = true)) { "Blocklist redirected to an unsafe URL" }
            val bytes = connection.inputStream.use { input ->
                val output = ByteArrayOutputStream()
                val buffer = ByteArray(16 * 1024)
                var total = 0
                while (true) {
                    val count = input.read(buffer)
                    if (count < 0) break
                    total += count
                    require(total <= MAX_LIST_BYTES) { "Blocklist is too large" }
                    output.write(buffer, 0, count)
                }
                output.toByteArray()
            }
            val text = bytes.toString(Charsets.UTF_8)
            val parsed = HostsListParser.parse(text)
            require(parsed.domains.size >= MIN_EXPECTED_ENTRIES) { "Blocklist content is invalid or incomplete" }
            return text to parsed.domains
        } finally {
            connection.disconnect()
        }
    }

    companion object {
        const val LIST_URL = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/multi-onlydomains.txt"
        private val MIRRORS = listOf(
            LIST_URL,
            "https://gcore.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/multi-onlydomains.txt",
            "https://fastly.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/multi-onlydomains.txt",
        )
        private val repoLock = Any()

        @Volatile
        private var memoryCache: Pair<Long, Set<String>>? = null

        private const val KEY_UPDATED_AT = "hagezi_multi_normal_updated_at"
        private const val UPDATE_INTERVAL_MS = 24L * 60L * 60L * 1_000L
        private const val CONNECT_TIMEOUT_MS = 4_500
        private const val READ_TIMEOUT_MS = 10_000
        private const val MAX_LIST_BYTES = 12 * 1024 * 1024
        private const val MIN_EXPECTED_ENTRIES = 10_000
    }
}
