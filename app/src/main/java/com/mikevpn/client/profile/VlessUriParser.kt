package com.mikevpn.client.profile

import com.google.gson.JsonParser
import java.net.IDN
import java.net.URI
import java.net.URLDecoder
import java.nio.charset.StandardCharsets
import java.util.UUID

/** Strict parser for common VLESS URI forms used by the public feed and manual import. */
object VlessUriParser {
    private val supportedNetworks = setOf("tcp", "ws", "grpc", "xhttp")
    private val hostHeaderPattern = Regex("^[A-Za-z0-9._:-]{1,253}$")
    private val barePercentPattern = Regex("%(?![0-9a-fA-F]{2})")

    fun parse(raw: String): VlessProfile {
        val input = raw.trim()
        require(input.length in 1..8_192) { "VLESS link is empty or too long" }
        // Split off #fragment before java.net.URI parsing so raw '|', brackets, spaces or emojis
        // in community remark tags do not reject otherwise valid VLESS links.
        val hashIndex = input.indexOf('#')
        val corePart = if (hashIndex >= 0) input.substring(0, hashIndex) else input
        val rawFragment = if (hashIndex >= 0) input.substring(hashIndex + 1) else null

        val uri = try {
            URI(corePart)
        } catch (_: Exception) {
            throw IllegalArgumentException("Invalid VLESS link")
        }
        require(uri.scheme.equals("vless", ignoreCase = true)) { "Only VLESS links are supported" }
        require(uri.rawUserInfo != null) { "VLESS link is missing its UUID" }
        val uuid = try {
            UUID.fromString(percentDecode(uri.rawUserInfo.substringBefore(':'))).toString()
        } catch (_: Exception) {
            throw IllegalArgumentException("VLESS UUID is invalid")
        }
        val rawHost = uri.host?.takeIf(String::isNotBlank)
            ?: throw IllegalArgumentException("VLESS link is missing a server host")
        val server = if (rawHost.contains(':')) rawHost.lowercase() else IDN.toASCII(rawHost).lowercase()
        val port = uri.port
        require(port in 1..65_535) { "VLESS port is invalid" }

        val query = parseQuery(uri.rawQuery.orEmpty())
        val encryption = query["encryption"]?.trim()
        require(encryption.isNullOrBlank() || encryption == "none") { "Unsupported VLESS encryption" }
        val network = when (query["type"]?.trim()?.lowercase().orEmpty()) {
            "", "tcp", "raw" -> "tcp"
            "splithttp" -> "xhttp"
            else -> query["type"]!!.trim().lowercase()
        }
        require(network in supportedNetworks) { "Unsupported VLESS transport: $network" }
        val security = query["security"]?.trim()?.lowercase().orEmpty().ifBlank { "none" }
        require(security in setOf("none", "tls", "reality")) { "Unsupported VLESS security: $security" }
        val serverName = query["sni"]?.trim()?.filter { !it.isISOControl() }?.takeIf(String::isNotEmpty)
        val publicKey = query["pbk"]?.trim()?.takeIf(String::isNotEmpty)
        val shortId = query["sid"]?.trim()?.takeIf(String::isNotEmpty)
        val spiderX = query["spx"]?.trim()?.takeIf(String::isNotEmpty)
        if (security == "reality") {
            require(!serverName.isNullOrBlank()) { "Reality link is missing SNI" }
            require(!publicKey.isNullOrBlank()) { "Reality link is missing its public key" }
        }
        val rawName = rawFragment?.let(::percentDecode)?.trim().orEmpty()
        val name = rawName.take(80).ifBlank { "$server:$port" }
        val alpn = query["alpn"]?.split(',')?.map(String::trim)?.filter(String::isNotEmpty).orEmpty()
        val hostHeader = cleanHostHeader(query["host"])
        val grpcAuthority = cleanHostHeader(query["authority"])
        val xhttpExtraJson = parseXhttpExtra(query["extra"])

        val rawFp = query["fp"]?.trim()?.takeIf(String::isNotEmpty)
        val fingerprint = if (rawFp.equals("unsafe", ignoreCase = true)) "chrome" else rawFp
        // Xray rejects VLESS flow (e.g. xtls-rprx-vision) on non-TCP transports or unencrypted links.
        val rawFlow = query["flow"]?.trim()?.takeIf(String::isNotEmpty)
        val flow = if (network == "tcp" && (security == "tls" || security == "reality")) rawFlow else null

        return VlessProfile(
            name = name,
            server = server,
            port = port,
            uuid = uuid,
            network = network,
            security = security,
            serverName = serverName,
            fingerprint = fingerprint,
            publicKey = publicKey,
            shortId = shortId,
            flow = flow,
            path = query["path"]?.takeIf(String::isNotEmpty),
            hostHeader = hostHeader,
            serviceName = query["servicename"]?.trim()?.takeIf(String::isNotEmpty),
            transportMode = query["mode"]?.trim()?.takeIf(String::isNotEmpty),
            alpn = alpn,
            originalUri = input,
            spiderX = spiderX,
            grpcAuthority = grpcAuthority,
            xhttpExtraJson = xhttpExtraJson,
        )
    }

    private fun cleanHostHeader(raw: String?): String? {
        val value = raw?.trim().orEmpty()
        if (value.isEmpty()) return null
        // Drop Telegram-channel spam injected into host= parameters in some public subscription feeds.
        if (!hostHeaderPattern.matches(value) || "---" in value) return null
        return value
    }

    private fun parseXhttpExtra(raw: String?): String? {
        val value = raw?.trim().orEmpty()
        if (value.isEmpty() || value == "null") return null
        return runCatching {
            val element = JsonParser.parseString(value)
            if (element.isJsonObject && element.asJsonObject.size() > 0) element.asJsonObject.toString() else null
        }.getOrNull()
    }

    private fun parseQuery(raw: String): Map<String, String> {
        if (raw.isBlank()) return emptyMap()
        return raw.split('&').mapNotNull { part ->
            if (part.isBlank()) return@mapNotNull null
            val pieces = part.split('=', limit = 2)
            val key = percentDecode(pieces[0]).lowercase()
            val value = pieces.getOrElse(1) { "" }.let(::percentDecode)
            key to value
        }.toMap()
    }

    private fun percentDecode(value: String): String {
        val safe = barePercentPattern.replace(value.replace("+", "%2B"), "%25")
        return URLDecoder.decode(safe, StandardCharsets.UTF_8.name())
    }
}
