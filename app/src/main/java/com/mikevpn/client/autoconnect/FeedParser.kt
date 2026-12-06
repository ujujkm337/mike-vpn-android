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
    /** True when tagged as coming from a whitelist/RU-SNI relay source. */
    val whitelist: Boolean = false,
    /** True when the SNI is Cloudflare / pages.dev / workers.dev (frequently throttled/reset by DPI). */
    val cfSni: Boolean = false,
)

/** Pure parsing/ordering logic for the community feed (kept free of Android types for unit tests). */
internal object FeedParser {
    const val SCHEMA_VERSION = 3
    private const val MAX_NODES = 2_000
    private const val VERIFIED_SHUFFLE_GROUP = 12

    private val ruSniSuffixes = listOf(
        ".ru", ".su", ".xn--p1ai", ".рф",
        "vk.com", "vk.me", "userapi.com", "vkuservideo.net", "vkuseraudio.net",
        "ok.ru", "okcdn.ru", "mycdn.me",
        "yandex.com", "yandex.net", "yastatic.net", "yandexcloud.net",
        "wildberries.by", "wbbasket.ru", "ozonusercontent.com",
        "sberbank.com", "avito.st", "dzeninfra.ru", "max.im", "2gis.com",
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
            val whitelist = (node.get("whitelist")?.takeIf { it.isJsonPrimitive }?.let { runCatching { it.asBoolean }.getOrNull() } ?: false) ||
                ruSni
            val cfSni = (node.get("cf_sni")?.takeIf { it.isJsonPrimitive }?.let { runCatching { it.asBoolean }.getOrNull() } ?: false) ||
                isCfSni(profile.serverName)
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
     * Probe order:
     * 1. Previously verified links on this phone (fastest reconnect).
     * 2. ALL indexer-verified links interleaved across categories (RU-SNI/whitelist relays,
     *    non-Cloudflare Reality, non-Cloudflare TLS, and Cloudflare-SNI last/lower-weight) so
     *    neither strict mobile whitelists nor TSPU Cloudflare throttling stalls the search.
     * 3. Unverified TCP-alive backup links, prioritizing RU-SNI/whitelist-only relays first,
     *    then by source tier in shuffled order.
     * Links in [excluded] (failed in this session) are dropped.
     */
    fun order(
        candidates: List<Candidate>,
        preferred: List<VlessProfile>,
        excluded: Set<String>,
        random: java.util.Random = java.util.Random(),
    ): List<Candidate> {
        val preferredIds = preferred.map(::identity).toSet()
        val byId = candidates.associateBy { identity(it.profile) }
        val head = preferred.mapNotNull { profile ->
            val id = identity(profile)
            if (id in excluded || !isEligibleForAuto(profile)) null
            else byId[id] ?: Candidate(
                profile = profile,
                tier = -1,
                ruSni = isRuSni(profile.serverName),
                whitelist = isRuSni(profile.serverName),
                cfSni = isCfSni(profile.serverName),
            )
        }
        val remaining = candidates.filter { identity(it.profile) !in excluded && identity(it.profile) !in preferredIds }
        val verifiedAll = remaining.filter { it.verified }
        val proven = interleaveVerified(verifiedAll, random)

        val unverified = remaining.filter { !it.verified }
        val isCleanWhitelist: (Candidate) -> Boolean = { it.ruSni || (it.whitelist && !it.cfSni) }
        val unvRuSni = unverified.filter { it.ruSni }.shuffled(random)
        val unvWhitelist = unverified.filter { !it.ruSni && it.whitelist && !it.cfSni }.shuffled(random)
        val unvRegular = unverified
            .filter { !isCleanWhitelist(it) && !it.cfSni }
            .groupBy { it.tier }
            .toSortedMap()
            .flatMap { (_, list) -> list.shuffled(random) }
        val unvCf = unverified
            .filter { !isCleanWhitelist(it) && it.cfSni }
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

        val isCleanWhitelist: (Candidate) -> Boolean = { it.ruSni || (it.whitelist && !it.cfSni) }
        val ruSni = sortAndShuffle(verified.filter { it.ruSni })
        val wlOther = sortAndShuffle(verified.filter { !it.ruSni && it.whitelist && !it.cfSni })
        val wl = ArrayDeque<Candidate>(ruSni.size + wlOther.size).apply {
            while (ruSni.isNotEmpty() || wlOther.isNotEmpty()) {
                ruSni.removeFirstOrNull()?.let(::addLast)
                wlOther.removeFirstOrNull()?.let(::addLast)
            }
        }
        val realityNonCf = sortAndShuffle(verified.filter { !isCleanWhitelist(it) && !it.cfSni && it.profile.security == "reality" })
        val tlsNonCf = sortAndShuffle(verified.filter { !isCleanWhitelist(it) && !it.cfSni && it.profile.security != "reality" })
        val cf = sortAndShuffle(verified.filter { !isCleanWhitelist(it) && it.cfSni })

        // Weighted round-robin: 2x RU-SNI/non-CF whitelist, 2x non-CF Reality, 1x non-CF TLS, plus 1x CF every 2 rounds.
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
