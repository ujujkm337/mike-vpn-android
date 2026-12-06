package com.mikevpn.client.autoconnect

import com.google.gson.JsonParser
import com.mikevpn.client.profile.VlessProfile
import com.mikevpn.client.profile.VlessUriParser

/** A feed entry that passed strict parsing; it is still untrusted until it passes a live probe. */
internal data class Candidate(val profile: VlessProfile, val tier: Int)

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
            unique.putIfAbsent(identity(profile), Candidate(profile, tier))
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
     * Probe order: previously verified links first, then lower tier (better curated sources) first;
     * inside a tier the order is shuffled so repeated attempts do not hammer the same dead nodes.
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
        val rest = candidates
            .filter { identity(it.profile) !in excluded && identity(it.profile) !in preferredIds }
            .groupBy { it.tier }
            .toSortedMap()
            .flatMap { (_, list) -> list.shuffled(random) }
        return head + rest
    }
}
