package com.mikevpn.client.engine

import com.google.gson.JsonArray
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import com.mikevpn.client.policy.DomainAction
import com.mikevpn.client.policy.DomainPolicy
import com.mikevpn.client.policy.DomainRule
import com.mikevpn.client.profile.VlessProfile

/** The app-owned policy passed to the Xray config compiler. */
data class XrayRoutingSnapshot(
    val adBlockEnabled: Boolean = true,
    val adBlockDomains: Set<String> = emptySet(),
    val adAllowlist: Set<String> = emptySet(),
    val domainRules: List<DomainRule> = emptyList(),
)

/** Builds a minimal Xray config; it intentionally supports VLESS only in this first client stage. */
object XrayConfigBuilder {
    /**
     * 1280 matches the IPv6 minimum MTU and prevents silent TLS fragmentation/blackholing over
     * Russian mobile LTE/5G 464XLAT & CGNAT links where effective path MTU is often ~1360–1420.
     */
    const val DEFAULT_MTU = 1_280
    private const val TCP_KEEP_ALIVE_INTERVAL_SEC = 30
    private const val TCP_KEEP_ALIVE_IDLE_SEC = 60
    private val ipv4Literal = Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")
    private val localLanCidrs = listOf(
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "::1/128",
        "fe80::/10",
        "fc00::/7",
    )

    private class PreparedPolicy(
        val adBlockEnabled: Boolean,
        val adAllowlist: List<String>,
        val userRules: List<DomainRule>,
        val blockedAdDomains: List<String>,
    )

    fun build(
        profile: VlessProfile,
        routing: XrayRoutingSnapshot = XrayRoutingSnapshot(),
        mtu: Int = DEFAULT_MTU,
        resolvedAddress: String? = null,
    ): String {
        require(mtu in 1_280..9_000) { "MTU is outside the supported range" }
        val prepared = preparePolicy(routing)
        val config = JsonObject()
        config.add("log", JsonObject().apply { addProperty("loglevel", "warning") })

        val tunSettings = JsonObject().apply {
            addProperty("name", "xray0")
            addProperty("MTU", mtu)
            addProperty("userLevel", 0)
        }
        val sniffing = JsonObject().apply {
            addProperty("enabled", true)
            addProperty("routeOnly", true)
            add("destOverride", JsonArray().apply {
                add("http")
                add("tls")
                add("quic")
            })
        }
        config.add("inbounds", JsonArray().apply {
            add(JsonObject().apply {
                addProperty("tag", "tun")
                addProperty("protocol", "tun")
                add("settings", tunSettings)
                add("sniffing", sniffing)
            })
        })

        val outbounds = JsonArray()
        outbounds.add(buildVlessOutbound(profile, resolvedAddress, enableKeepAlive = true))
        outbounds.add(JsonObject().apply {
            addProperty("tag", "direct")
            addProperty("protocol", "freedom")
            add("settings", JsonObject())
        })
        outbounds.add(JsonObject().apply {
            addProperty("tag", "block")
            addProperty("protocol", "blackhole")
            add("settings", JsonObject().apply {
                add("response", JsonObject().apply { addProperty("type", "none") })
            })
        })
        outbounds.add(buildDnsOutbound(prepared))
        config.add("outbounds", outbounds)

        config.add("dns", JsonObject().apply {
            // Built-in DNS resolver traffic gets its own routing tag so upstream DNS
            // queries are sent through the selected VLESS outbound, not the raw network.
            // UseIPv4 avoids multi-second AAAA blackhole timeouts on IPv4-only community relays.
            addProperty("tag", "dns-proxy")
            addProperty("queryStrategy", "UseIPv4")
            add("servers", JsonArray().apply {
                add("1.1.1.1")
                add("8.8.8.8")
                add("9.9.9.9")
            })
        })
        config.add("routing", JsonObject().apply {
            addProperty("domainStrategy", "AsIs")
            add("rules", buildRoutingRules(prepared))
        })
        return config.toString()
    }

    /**
     * Minimal config used only for local candidate probing via Libv2ray.measureOutboundDelay:
     * a single VLESS outbound (the core strips inbounds/routing/DNS for this call). Uses exactly
     * the same outbound builder as the real tunnel, so a passing probe exercises the same
     * transport, security and credentials.
     *
     * When [resolvedAddress] is supplied, Xray dials the exact IP that succeeded during Android's
     * TCP reachability check while preserving TLS SNI and HTTP Host headers for domain servers.
     */
    fun buildProbeConfig(profile: VlessProfile, resolvedAddress: String? = null): String {
        val config = JsonObject()
        config.add("log", JsonObject().apply { addProperty("loglevel", "none") })
        config.add("outbounds", JsonArray().apply { add(buildVlessOutbound(profile, resolvedAddress, enableKeepAlive = false)) })
        return config.toString()
    }

    internal fun buildVlessOutbound(
        profile: VlessProfile,
        resolvedAddress: String? = null,
        enableKeepAlive: Boolean = false,
    ): JsonObject {
        val cleanResolved = resolvedAddress?.trim()?.takeIf { it.isNotEmpty() }
        val dialAddress = cleanResolved ?: profile.server
        val serverIsDomain = !isIpLiteral(profile.server)
        val effectiveTlsSni = profile.serverName ?: if (cleanResolved != null && serverIsDomain) profile.server else null
        val effectiveHost = profile.hostHeader ?: if (cleanResolved != null && serverIsDomain) profile.server else null

        val user = JsonObject().apply {
            addProperty("id", profile.uuid)
            addProperty("encryption", "none")
            if (profile.network == "tcp" && (profile.security == "tls" || profile.security == "reality")) {
                profile.flow?.let { addProperty("flow", it) }
            }
        }
        val settings = JsonObject().apply {
            add("vnext", JsonArray().apply {
                add(JsonObject().apply {
                    addProperty("address", dialAddress)
                    addProperty("port", profile.port)
                    add("users", JsonArray().apply { add(user) })
                })
            })
        }
        val streamSettings = JsonObject().apply {
            addProperty("network", profile.network)
            addProperty("security", profile.security)
            if (enableKeepAlive) {
                add("sockopt", JsonObject().apply {
                    addProperty("tcpKeepAliveInterval", TCP_KEEP_ALIVE_INTERVAL_SEC)
                    addProperty("tcpKeepAliveIdle", TCP_KEEP_ALIVE_IDLE_SEC)
                })
            }
            when (profile.security) {
                "reality" -> add("realitySettings", JsonObject().apply {
                    addProperty("show", false)
                    addProperty("serverName", profile.serverName)
                    addProperty("fingerprint", profile.fingerprint ?: "chrome")
                    addProperty("publicKey", profile.publicKey)
                    profile.shortId?.let { addProperty("shortId", it) }
                    addProperty("spiderX", profile.spiderX?.takeIf(String::isNotBlank) ?: "/")
                })
                "tls" -> add("tlsSettings", JsonObject().apply {
                    effectiveTlsSni?.let { addProperty("serverName", it) }
                    profile.fingerprint?.let { addProperty("fingerprint", it) }
                    addProperty("allowInsecure", false)
                    if (profile.alpn.isNotEmpty()) {
                        add("alpn", JsonArray().apply { profile.alpn.forEach { value -> add(value) } })
                    }
                })
            }
            when (profile.network) {
                "ws" -> add("wsSettings", JsonObject().apply {
                    profile.path?.let { addProperty("path", it) }
                    effectiveHost?.let { host ->
                        add("headers", JsonObject().apply { addProperty("Host", host) })
                    }
                })
                "grpc" -> add("grpcSettings", JsonObject().apply {
                    profile.serviceName?.let { addProperty("serviceName", it) }
                    profile.grpcAuthority?.let { addProperty("authority", it) }
                    addProperty("multiMode", profile.transportMode.equals("multi", ignoreCase = true))
                })
                "xhttp" -> add("xhttpSettings", JsonObject().apply {
                    effectiveHost?.let { addProperty("host", it) }
                    profile.path?.let { addProperty("path", it) }
                    profile.transportMode?.let { addProperty("mode", it) }
                    profile.xhttpExtraJson?.let { rawExtra ->
                        runCatching { JsonParser.parseString(rawExtra) }
                            .getOrNull()
                            ?.takeIf { it.isJsonObject }
                            ?.let { add("extra", it.asJsonObject) }
                    }
                })
            }
        }
        return JsonObject().apply {
            addProperty("tag", "proxy")
            addProperty("protocol", "vless")
            add("settings", settings)
            add("streamSettings", streamSettings)
        }
    }

    private fun isIpLiteral(host: String): Boolean {
        val unbracketed = host.removePrefix("[").removeSuffix("]")
        return unbracketed.contains(':') || ipv4Literal.matches(unbracketed)
    }

    /**
     * Normalizes domains once and uses an O(labels) HashSet suffix walk so large blocklists
     * (150k+ HaGeZi entries) build quickly without quadratic scans or extra memory spikes.
     */
    private fun preparePolicy(snapshot: XrayRoutingSnapshot): PreparedPolicy {
        val userRules = snapshot.domainRules
            .map { it.copy(domain = DomainPolicy.normalizeDomain(it.domain)) }
            .sortedByDescending { it.domain.length }
        if (!snapshot.adBlockEnabled) {
            return PreparedPolicy(
                adBlockEnabled = false,
                adAllowlist = emptyList(),
                userRules = userRules,
                blockedAdDomains = emptyList(),
            )
        }
        val allowList = normalize(snapshot.adAllowlist)
        val exemptSet = HashSet<String>(allowList.size + userRules.size)
        exemptSet.addAll(allowList)
        userRules.forEach { rule -> if (rule.action != DomainAction.BLOCK) exemptSet.add(rule.domain) }

        val seen = HashSet<String>(snapshot.adBlockDomains.size)
        val blocked = ArrayList<String>(snapshot.adBlockDomains.size)
        for (raw in snapshot.adBlockDomains) {
            val normalized = runCatching { DomainPolicy.normalizeDomain(raw) }.getOrNull() ?: continue
            if (!seen.add(normalized)) continue
            if (exemptSet.isNotEmpty() && isDomainOrSubdomainIn(normalized, exemptSet)) continue
            blocked.add(normalized)
        }
        return PreparedPolicy(
            adBlockEnabled = true,
            adAllowlist = allowList,
            userRules = userRules,
            blockedAdDomains = blocked,
        )
    }

    private fun isDomainOrSubdomainIn(domain: String, parents: Set<String>): Boolean {
        if (domain in parents) return true
        var dot = domain.indexOf('.')
        while (dot >= 0 && dot + 1 < domain.length) {
            if (domain.substring(dot + 1) in parents) return true
            dot = domain.indexOf('.', dot + 1)
        }
        return false
    }

    private fun buildDnsOutbound(policy: PreparedPolicy): JsonObject {
        val dnsRules = JsonArray()
        if (policy.adBlockEnabled) {
            addPreNormalizedDnsRule(dnsRules, policy.adAllowlist, action = "hijack")
        }
        policy.userRules.forEach { rule ->
            addPreNormalizedDnsRule(
                dnsRules,
                listOf(rule.domain),
                action = if (rule.action == DomainAction.BLOCK) "return" else "hijack",
                rCode = if (rule.action == DomainAction.BLOCK) 3 else null,
            )
        }
        if (policy.adBlockEnabled) {
            addPreNormalizedDnsRule(dnsRules, policy.blockedAdDomains, action = "return", rCode = 3)
        }
        return JsonObject().apply {
            addProperty("tag", "dns-out")
            addProperty("protocol", "dns")
            add("settings", JsonObject().apply { add("rules", dnsRules) })
        }
    }

    private fun buildRoutingRules(policy: PreparedPolicy): JsonArray {
        val rules = JsonArray()
        rules.add(JsonObject().apply {
            addProperty("type", "field")
            add("inboundTag", JsonArray().apply { add("dns-proxy") })
            addProperty("outboundTag", "proxy")
        })
        listOf("udp", "tcp").forEach { network ->
            rules.add(JsonObject().apply {
                addProperty("type", "field")
                add("inboundTag", JsonArray().apply { add("tun") })
                addProperty("network", network)
                addProperty("port", "53")
                addProperty("outboundTag", "dns-out")
            })
        }
        // Keep local Wi-Fi routers, printers and LAN devices reachable directly.
        rules.add(JsonObject().apply {
            addProperty("type", "field")
            add("ip", JsonArray().apply { localLanCidrs.forEach(::add) })
            addProperty("outboundTag", "direct")
        })

        if (policy.adBlockEnabled) addPreNormalizedDomainRule(rules, policy.adAllowlist, "proxy")
        policy.userRules.forEach { rule ->
            val tag = when (rule.action) {
                DomainAction.PROXY -> "proxy"
                DomainAction.DIRECT -> "direct"
                DomainAction.BLOCK -> "block"
            }
            addPreNormalizedDomainRule(rules, listOf(rule.domain), tag)
        }
        if (policy.adBlockEnabled) {
            addPreNormalizedDomainRule(rules, policy.blockedAdDomains, "block")
        }
        return rules
    }

    private fun addPreNormalizedDnsRule(
        rules: JsonArray,
        domains: Collection<String>,
        action: String,
        rCode: Int? = null,
    ) {
        if (domains.isEmpty()) return
        rules.add(JsonObject().apply {
            addProperty("action", action)
            rCode?.let { addProperty("rCode", it) }
            add("domain", domainArray(domains))
        })
    }

    private fun addPreNormalizedDomainRule(rules: JsonArray, domains: Collection<String>, outboundTag: String) {
        if (domains.isEmpty()) return
        rules.add(JsonObject().apply {
            addProperty("type", "field")
            add("domain", domainArray(domains))
            addProperty("outboundTag", outboundTag)
        })
    }

    private fun domainArray(domains: Collection<String>) = JsonArray().apply {
        domains.forEach { add("domain:$it") }
    }

    private fun normalize(domains: Collection<String>): List<String> = domains
        .asSequence()
        .mapNotNull { raw -> runCatching { DomainPolicy.normalizeDomain(raw) }.getOrNull() }
        .distinct()
        .toList()
}
