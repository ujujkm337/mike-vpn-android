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
)

/** Pure parsing/ordering logic for the community feed (kept free of Android types for unit tests). */
internal object FeedParser {
    const val SCHEMA_VERSION = 3
    private const val MAX_NODES = 2_000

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
            unique.putIfAbsent(identity(profile), Candidate(profile, tier, verified, latency))
        }
        return unique.values.toList()
    }

    /**
     * Plain `security=none` VLESS carries traffic without transport encryption, so automatic
     * selection never picks it.
     */
    fun isEligibleForAuto(profile: VlessProfile): Boolean = profile.security == "tls" || profile.security == "reality"

    fun identity(profile: VlessProfile): String = "${profile.server}:${profile.port}:${profile.uuid}"

    /**
     * Probe order: previously verified links first, then links the feed indexer proved with real
     * traffic (fastest first, shuffled inside small latency groups so thousands of phones do not all
     * hammer the very same server), then everything else by tier in shuffled order.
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
            if (id in excluded || !isEligibleForAuto(profile)) null else byId[id] ?: Candidate(profile, -1)
        }
        val remaining = candidates.filter { identity(it.profile) !in excluded && identity(it.profile) !in preferredIds }
        val proven = remaining
            .filter { it.verified }
            .sortedWith(compareBy<Candidate>({ it.latencyMs }, { it.tier }))
            .chunked(VERIFIED_SHUFFLE_GROUP)
            .flatMap { it.shuffled(random) }
        val rest = remaining
            .filter { !it.verified }
            .groupBy { it.tier }
            .toSortedMap()
            .flatMap { (_, list) -> list.shuffled(random) }
        return head + proven + rest
    }

    private const val VERIFIED_SHUFFLE_GROUP = 12
}
