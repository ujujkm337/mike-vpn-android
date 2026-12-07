package com.mikevpn.client.autoconnect

import com.google.gson.JsonParser
import com.mikevpn.client.profile.VlessProfile
import com.mikevpn.client.profile.VlessUriParser

/** A feed entry that passed strict parsing; it is still untrusted until it passes a live probe. */
internal data class Candidate(
    val profile: VlessProfile,
    val tier: Int,
    /** True when the feed indexer pushed real HTTPS traffic through this link (Xray-core on GitHub). */
    val verified: Boolean = false,
    val latencyMs: Int = Int.MAX_VALUE,
    /** True when the SNI matches a Russian/local domain often permitted on mobile whitelists. */
    val ruSni: Boolean = false,
    /** True when tagged as coming from a whitelist/RU-SNI relay source (and not Cloudflare). */
    val whitelist: Boolean = false,
    /** True when the SNI or server IP belongs to Cloudflare (frequently throttled/reset by DPI). */
    val cfSni: Boolean = false,
)

/** Pure parsing/ordering logic for the community feed (kept free of Android types for unit tests). */
internal object FeedParser {
    const val SCHEMA_VERSION = 3
    private const val MAX_NODES = 2_500
    private const val VERIFIED_SHUFFLE_GROUP = 12

    private val ruSniSuffixes = listOf(
        ".ru", ".su", ".xn--p1ai", ".рф",
        "vk.com", "vk.me", "vk.cc", "vk-portal.net",
        "userapi.com", "vkuservideo.net", "vkuseraudio.net",
        "ok.ru", "okcdn.ru", "mycdn.me", "my.com", "mradx.net",
        "yandex.com", "yandex.net", "yandex.by", "yandex.kz",
        "yastatic.net", "yandexcloud.net",
        "wildberries.by", "wbbasket.ru", "wbstatic.net",
        "ozonusercontent.com", "ozon.travel",
        "sberbank.com", "avito.st", "dzeninfra.ru",
        "max.im", "2gis.com", "ngenix.net",
    )
    private val cfSniExact = setOf("cloudflare.com", "www.cloudflare.com", "speed.cloudflare.com", "one.one.one.one")
    private val cfSniSuffixes = listOf(".pages.dev", ".workers.dev", ".trycloudflare.com", ".cloudflare.net")

    fun parse(body: String): List<Candidate> {
        val root = JsonParser.parseString(body).asJsonObject
        require(root.get("schema_version")?.asInt == SCHEMA_VERSION) { "Unsupported community feed format" }
        val nodes = root.getAsJsonArray("nodes") ?: return emptyList()
        val unique = LinkedHashMap<String, Candidate>()
        nodes.take(MAX_NODES).forEach { element ->
            val node = element.takeIf { it.isJsonObject }?.asJsonObject ?: return@forEach
            val uri = node.get("uri")?.takeIf { it.isJsonPrimitive }?.asString ?: return@forEach
            val tier = node.get("tier")?.takeIf { it.isJsonPrimitive }?.let { runCatching { it.asInt }.getOrNull() } ?: 5
            val profile = runCatching { VlessUriParser.parse(uri) }.getOrNull() ?: return@forEach
            if (!isEligibleForAuto(profile)) return@forEach
            val verified = node.get("verified")?.takeIf { it.isJsonPrimitive }?.let { runCatching { it.asBoolean }.getOrNull() } ?: false
            val latency = node.get("latency_ms")?.takeIf { it.isJsonPrimitive }?.let { runCatching { it.asInt }.getOrNull() } ?: Int.MAX_VALUE
            val ruSni = (node.get("ru_sni")?.takeIf { it.isJsonPrimitive }?.let { runCatching { it.asBoolean }.getOrNull() } ?: false) ||
                isRuSni(profile.serverName)
            val cfSni = (node.get("cf_sni")?.takeIf { it.isJsonPrimitive }?.let { runCatching { it.asBoolean }.getOrNull() } ?: false) ||
                isCfSni(profile.serverName) ||
                isCloudflareIp(profile.server)
            val rawWhitelist = (node.get("whitelist")?.takeIf { it.isJsonPrimitive }?.let { runCatching { it.asBoolean }.getOrNull() } ?: false) ||
                ruSni
            val whitelist = rawWhitelist && !cfSni
            val candidate = Candidate(profile, tier, verified, latency, ruSni, whitelist, cfSni)
            val id = identity(profile)
            val existing = unique[id]
            if (existing == null || isBetterDuplicate(candidate, existing)) {
                unique[id] = candidate
            }
        }
        return unique.values.toList()
    }

    fun isRuSni(sni: String?): Boolean {
        val host = sni?.trim()?.trimEnd('.')?.lowercase().orEmpty()
        if (host.isEmpty()) return false
        return ruSniSuffixes.any { suffix ->
            if (suffix.startsWith('.')) host.endsWith(suffix)
            else host == suffix || host.endsWith(".$suffix")
        }
    }

    private val cfIpv4Cidrs: List<Pair<Long, Long>> = listOf(
        cidr("173.245.48.0", 20),
        cidr("103.21.244.0", 22),
        cidr("103.22.200.0", 22),
        cidr("103.31.4.0", 22),
        cidr("141.101.64.0", 18),
        cidr("108.162.192.0", 18),
        cidr("190.93.240.0", 20),
        cidr("188.114.96.0", 20),
        cidr("197.234.240.0", 22),
        cidr("198.41.128.0", 17),
        cidr("162.158.0.0", 15),
        cidr("104.16.0.0", 13),
        cidr("104.24.0.0", 14),
        cidr("172.64.0.0", 13),
        cidr("131.0.72.0", 22),
    )

    private fun cidr(ip: String, prefix: Int): Pair<Long, Long> {
        val mask = if (prefix == 0) 0L else (0xFFFFFFFFL shl (32 - prefix)) and 0xFFFFFFFFL
        return (parseIpv4(ip) and mask) to mask
    }

    private fun parseIpv4(ip: String): Long {
        val parts = ip.split('.')
        if (parts.size != 4) return -1L
        var value = 0L
        for (part in parts) {
            val octet = part.toIntOrNull() ?: return -1L
            if (octet !in 0..255) return -1L
            value = (value shl 8) or octet.toLong()
        }
        return value
    }

    /** Detects Cloudflare anycast IPv4 addresses (frequently throttled/reset by TSPU in Russia). */
    fun isCloudflareIp(ip: String?): Boolean {
        val text = ip?.trim()?.removePrefix("[")?.removeSuffix("]")?.substringBefore('%').orEmpty()
        if (text.isEmpty() || ':' in text) return false
        val addr = parseIpv4(text)
        if (addr < 0L) return false
        return cfIpv4Cidrs.any { (network, mask) -> (addr and mask) == network }
    }

    /** True when the candidate can be used in strict Russian mobile whitelist bypass mode. */
    fun isWhitelistEligible(candidate: Candidate, resolvedIp: String? = null): Boolean {
        val isCf = candidate.cfSni || isCloudflareIp(candidate.profile.server) || isCloudflareIp(resolvedIp)
        if (isCf) return false
        return candidate.ruSni || candidate.whitelist || isRuSni(candidate.profile.serverName)
    }

    /**
     * Strict probe priority bucket (lower = probed first) after TCP resolution.
     * - Normal mode ([whitelistOnly] = false): puts all verified non-CF Reality (EU + RU-SNI) into
     *   bucket 0 so the fastest local route wins by TCP RTT, while keeping Cloudflare last (8–9).
     * - Whitelist bypass mode ([whitelistOnly] = true): prioritizes RU-SNI Reality (both verified
     *   and RU-only unverified relays) and RU-CIDR whitelist nodes ahead of everything else.
     */
    fun priorityBucket(candidate: Candidate, resolvedIp: String? = null, whitelistOnly: Boolean = false): Int {
        val isCf = candidate.cfSni || isCloudflareIp(candidate.profile.server) || isCloudflareIp(resolvedIp)
        if (isCf) return if (candidate.verified) 8 else 9
        val isReality = candidate.profile.security == "reality"
        if (whitelistOnly) {
            return when {
                candidate.verified && candidate.ruSni && isReality -> 0
                !candidate.verified && candidate.ruSni && isReality -> 1
                candidate.verified && candidate.ruSni -> 2
                candidate.verified && candidate.whitelist && isReality -> 3
                !candidate.verified && candidate.ruSni -> 4
                !candidate.verified && candidate.whitelist && isReality -> 5
                candidate.verified && candidate.whitelist -> 6
                else -> 7
            }
        }
        return when {
            candidate.verified && isReality -> 0
            candidate.verified && candidate.ruSni -> 1
            candidate.verified && candidate.whitelist -> 2
            !candidate.verified && candidate.ruSni -> 3
            !candidate.verified && candidate.whitelist && isReality -> 4
            candidate.verified -> 5
            !candidate.verified && candidate.whitelist -> 6
            else -> 7
        }
    }

    fun isCfSni(sni: String?): Boolean {
        val host = sni?.trim()?.trimEnd('.')?.lowercase().orEmpty()
        if (host.isEmpty()) return false
        return host in cfSniExact || cfSniSuffixes.any { host.endsWith(it) }
    }

    private fun isBetterDuplicate(incoming: Candidate, existing: Candidate): Boolean {
        if (incoming.verified != existing.verified) return incoming.verified
        if (incoming.ruSni != existing.ruSni) return incoming.ruSni
        if (incoming.whitelist != existing.whitelist) return incoming.whitelist
        return incoming.latencyMs < existing.latencyMs
    }

    /**
     * Plain `security=none` VLESS carries traffic without transport encryption, so automatic
     * selection never picks it.
     */
    fun isEligibleForAuto(profile: VlessProfile): Boolean = profile.security == "tls" || profile.security == "reality"

    fun identity(profile: VlessProfile): String = "${profile.server}:${profile.port}:${profile.uuid}"

    /**
     * Orders candidates for probing:
     * 1. Previously verified links on this phone (fastest reconnect).
     * 2. Indexer-verified links balanced across categories (or strictly RU/whitelist when
     *    [whitelistOnly] is enabled).
     * 3. Unverified TCP-alive backup links (RU-SNI & whitelist relays first).
     */
    fun order(
        candidates: List<Candidate>,
        preferred: List<VlessProfile>,
        excluded: Set<String>,
        random: java.util.Random = java.util.Random(),
        whitelistOnly: Boolean = false,
    ): List<Candidate> {
        val preferredIds = preferred.map(::identity).toSet()
        val byId = candidates.associateBy { identity(it.profile) }
        val head = preferred.mapNotNull { profile ->
            val id = identity(profile)
            if (id in excluded || !isEligibleForAuto(profile)) {
                null
            } else {
                val cf = isCfSni(profile.serverName) || isCloudflareIp(profile.server)
                val ru = isRuSni(profile.serverName)
                val resolved = byId[id] ?: Candidate(
                    profile = profile,
                    tier = -1,
                    ruSni = ru,
                    whitelist = ru && !cf,
                    cfSni = cf,
                )
                if (whitelistOnly && !isWhitelistEligible(resolved)) null else resolved
            }
        }
        val remaining = candidates.filter { candidate ->
            val id = identity(candidate.profile)
            id !in excluded &&
                id !in preferredIds &&
                (!whitelistOnly || isWhitelistEligible(candidate))
        }
        if (whitelistOnly) {
            val verRu = remaining.filter { it.verified && it.ruSni }.sortedBy { it.latencyMs }
            val unvRu = remaining.filter { !it.verified && it.ruSni }.shuffled(random)
            val verWl = remaining.filter { it.verified && !it.ruSni && it.whitelist }.sortedBy { it.latencyMs }
            val unvWl = remaining.filter { !it.verified && !it.ruSni && it.whitelist }.shuffled(random)
            return head + verRu + unvRu + verWl + unvWl
        }

        val verifiedAll = remaining.filter { it.verified }
        val proven = interleaveVerified(verifiedAll, random)

        val unverified = remaining.filter { !it.verified }
        val isCf: (Candidate) -> Boolean = { it.cfSni || isCloudflareIp(it.profile.server) }
        val isCleanWhitelist: (Candidate) -> Boolean = { (it.ruSni || it.whitelist) && !isCf(it) }
        val unvRuSni = unverified.filter { it.ruSni && !isCf(it) }.shuffled(random)
        val unvWhitelist = unverified.filter { !it.ruSni && it.whitelist && !isCf(it) }.shuffled(random)
        val unvRegular = unverified
            .filter { !isCleanWhitelist(it) && !isCf(it) }
            .groupBy { it.tier }
            .toSortedMap()
            .flatMap { (_, list) -> list.shuffled(random) }
        val unvCf = unverified
            .filter { isCf(it) }
            .groupBy { it.tier }
            .toSortedMap()
            .flatMap { (_, list) -> list.shuffled(random) }

        return head + proven + unvRuSni + unvWhitelist + unvRegular + unvCf
    }

    private fun interleaveVerified(verified: List<Candidate>, random: java.util.Random): List<Candidate> {
        if (verified.size <= 1) return verified
        fun sortAndShuffle(items: List<Candidate>): ArrayDeque<Candidate> = ArrayDeque(
            items
                .sortedWith(compareBy<Candidate>({ it.latencyMs }, { it.tier }))
                .chunked(VERIFIED_SHUFFLE_GROUP)
                .flatMap { it.shuffled(random) },
        )

        val isCf: (Candidate) -> Boolean = { it.cfSni || isCloudflareIp(it.profile.server) }
        val isCleanWhitelist: (Candidate) -> Boolean = { (it.ruSni || it.whitelist) && !isCf(it) }
        val ruSni = sortAndShuffle(verified.filter { it.ruSni && !isCf(it) })
        val wlOther = sortAndShuffle(verified.filter { !it.ruSni && it.whitelist && !isCf(it) })
        val wl = ArrayDeque<Candidate>(ruSni.size + wlOther.size).apply {
            while (ruSni.isNotEmpty() || wlOther.isNotEmpty()) {
                ruSni.removeFirstOrNull()?.let(::addLast)
                wlOther.removeFirstOrNull()?.let(::addLast)
            }
        }
        val realityNonCf = sortAndShuffle(verified.filter { !isCleanWhitelist(it) && !isCf(it) && it.profile.security == "reality" })
        val tlsNonCf = sortAndShuffle(verified.filter { !isCleanWhitelist(it) && !isCf(it) && it.profile.security != "reality" })
        val cf = sortAndShuffle(verified.filter { isCf(it) })

        val out = ArrayList<Candidate>(verified.size)
        var round = 0
        while (wl.isNotEmpty() || realityNonCf.isNotEmpty() || tlsNonCf.isNotEmpty() || cf.isNotEmpty()) {
            repeat(2) { wl.removeFirstOrNull()?.let(out::add) }
            repeat(2) { realityNonCf.removeFirstOrNull()?.let(out::add) }
            tlsNonCf.removeFirstOrNull()?.let(out::add)
            if (round % 2 == 1 || (wl.isEmpty() && realityNonCf.isEmpty() && tlsNonCf.isEmpty())) {
                cf.removeFirstOrNull()?.let(out::add)
            }
            round++
        }
        return out
    }
}
