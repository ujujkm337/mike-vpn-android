package com.mikevpn.client.engine

import com.google.gson.JsonParser
import com.mikevpn.client.policy.DomainAction
import com.mikevpn.client.policy.DomainRule
import com.mikevpn.client.profile.VlessUriParser
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class XrayConfigBuilderTest {
    private val profile = VlessUriParser.parse(
        "vless://9548ef84-b54d-41dc-b17c-9da21d52ba82@vpn.example:443" +
            "?security=reality&type=tcp&sni=site.example&fp=chrome&flow=xtls-rprx-vision" +
            "&pbk=public_key&sid=abcd#Secret%20name",
    )

    @Test
    fun `builds tun inbound and valid vless reality outbound without insecure tls`() {
        val json = JsonParser.parseString(XrayConfigBuilder.build(profile)).asJsonObject
        val inbound = json.getAsJsonArray("inbounds").first().asJsonObject
        val outbound = json.getAsJsonArray("outbounds").first().asJsonObject

        assertEquals("tun", inbound.get("protocol").asString)
        assertEquals("xray0", inbound.getAsJsonObject("settings").get("name").asString)
        assertEquals("vless", outbound.get("protocol").asString)
        assertEquals("xtls-rprx-vision", outbound.getAsJsonObject("settings")
            .getAsJsonArray("vnext").first().asJsonObject
            .getAsJsonArray("users").first().asJsonObject.get("flow").asString)
        assertFalse(json.toString().contains("Secret name"))
        assertFalse(json.toString().contains("allowInsecure\":true"))
    }

    @Test
    fun `user routing exceptions override adblock for DNS and outbound rules`() {
        val json = JsonParser.parseString(
            XrayConfigBuilder.build(
                profile,
                XrayRoutingSnapshot(
                    adBlockEnabled = true,
                    adBlockDomains = setOf(
                        "ads.example",
                        "blocked.example",
                        "sub.allowed.example",
                        "sub.private.example",
                        "proxy-exempt.example",
                    ),
                    adAllowlist = setOf("allowed.example"),
                    domainRules = listOf(
                        DomainRule("private.example", DomainAction.DIRECT),
                        DomainRule("ads.example", DomainAction.DIRECT),
                        DomainRule("proxy-exempt.example", DomainAction.PROXY),
                        DomainRule("manual-block.example", DomainAction.BLOCK),
                    ),
                ),
            ),
        ).asJsonObject
        val outbounds = json.getAsJsonArray("outbounds").map { it.asJsonObject }
        val dnsRules = outbounds.first { it.get("tag").asString == "dns-out" }
            .getAsJsonObject("settings").getAsJsonArray("rules")
        fun dnsRuleIndex(domain: String, action: String) = dnsRules.indexOfFirst { element ->
            val rule = element.asJsonObject
            rule.get("action").asString == action &&
                rule.getAsJsonArray("domain").any { it.asString == "domain:$domain" }
        }

        val allowDnsIndex = dnsRuleIndex("allowed.example", "hijack")
        val directDnsIndex = dnsRuleIndex("ads.example", "hijack")
        val proxyDnsIndex = dnsRuleIndex("proxy-exempt.example", "hijack")
        val manualBlockDnsIndex = dnsRuleIndex("manual-block.example", "return")
        val adBlockDnsIndex = dnsRuleIndex("blocked.example", "return")
        assertTrue(allowDnsIndex >= 0)
        assertTrue(listOf(directDnsIndex, proxyDnsIndex, manualBlockDnsIndex).all { it > allowDnsIndex })
        assertTrue(adBlockDnsIndex > maxOf(directDnsIndex, proxyDnsIndex, manualBlockDnsIndex))
        assertEquals(3, dnsRules[manualBlockDnsIndex].asJsonObject.get("rCode").asInt)
        val blockedDomains = dnsRules[adBlockDnsIndex].asJsonObject.getAsJsonArray("domain").map { it.asString }
        assertEquals(listOf("domain:blocked.example"), blockedDomains)

        val routingRules = json.getAsJsonObject("routing").getAsJsonArray("rules")
        fun routingRuleIndex(domain: String) = routingRules.indexOfFirst { element ->
            element.asJsonObject.get("domain")?.asJsonArray?.any { it.asString == "domain:$domain" } == true
        }
        val allowRuleIndex = routingRuleIndex("allowed.example")
        val directRuleIndex = routingRuleIndex("ads.example")
        val proxyRuleIndex = routingRuleIndex("proxy-exempt.example")
        val adBlockRuleIndex = routingRuleIndex("blocked.example")
        assertTrue(allowRuleIndex >= 0)
        assertTrue(listOf(directRuleIndex, proxyRuleIndex).all { it > allowRuleIndex })
        assertTrue(adBlockRuleIndex > maxOf(directRuleIndex, proxyRuleIndex))
        assertEquals("direct", routingRules[directRuleIndex].asJsonObject.get("outboundTag").asString)
        assertEquals("proxy", routingRules[proxyRuleIndex].asJsonObject.get("outboundTag").asString)
        assertEquals("block", routingRules[adBlockRuleIndex].asJsonObject.get("outboundTag").asString)
    }

    @Test
    fun `user DNS block rule works even with adblock disabled`() {
        val json = JsonParser.parseString(
            XrayConfigBuilder.build(
                profile,
                XrayRoutingSnapshot(
                    adBlockEnabled = false,
                    domainRules = listOf(DomainRule("manual.example", DomainAction.BLOCK)),
                ),
            ),
        ).asJsonObject
        val dnsOut = json.getAsJsonArray("outbounds").map { it.asJsonObject }
            .first { it.get("tag").asString == "dns-out" }
        val dnsRule = dnsOut.getAsJsonObject("settings").getAsJsonArray("rules").first().asJsonObject
        assertEquals("return", dnsRule.get("action").asString)
        assertEquals(3, dnsRule.get("rCode").asInt)
        assertEquals("domain:manual.example", dnsRule.getAsJsonArray("domain")[0].asString)
    }

    @Test
    fun `TLS transport keeps certificate validation enabled`() {
        val tlsProfile = VlessUriParser.parse(
            "vless://9548ef84-b54d-41dc-b17c-9da21d52ba82@vpn.example:443" +
                "?security=tls&sni=site.example&type=ws&path=%2Fvpn&host=cdn.example&alpn=h2%2Chttp%2F1.1",
        )
        val json = JsonParser.parseString(XrayConfigBuilder.build(tlsProfile)).asJsonObject
        val stream = json.getAsJsonArray("outbounds")[0].asJsonObject.getAsJsonObject("streamSettings")
        assertEquals("ws", stream.get("network").asString)
        assertEquals(false, stream.getAsJsonObject("tlsSettings").get("allowInsecure").asBoolean)
        assertEquals("/vpn", stream.getAsJsonObject("wsSettings").get("path").asString)
    }

    @Test
    fun `resolvedAddress dials exact IP while preserving TLS SNI and WS Host for domain server`() {
        val domainTls = VlessUriParser.parse(
            "vless://9548ef84-b54d-41dc-b17c-9da21d52ba82@edge.example.com:443?security=tls&type=ws&path=%2Fws",
        )
        val json = JsonParser.parseString(
            XrayConfigBuilder.buildProbeConfig(domainTls, resolvedAddress = "203.0.113.10"),
        ).asJsonObject
        val outbound = json.getAsJsonArray("outbounds")[0].asJsonObject
        val vnext = outbound.getAsJsonObject("settings").getAsJsonArray("vnext")[0].asJsonObject
        val stream = outbound.getAsJsonObject("streamSettings")
        assertEquals("203.0.113.10", vnext.get("address").asString)
        assertEquals("edge.example.com", stream.getAsJsonObject("tlsSettings").get("serverName").asString)
        assertEquals("edge.example.com", stream.getAsJsonObject("wsSettings").getAsJsonObject("headers").get("Host").asString)
    }

    @Test
    fun `probe config forwards custom spiderX and xhttp extra object`() {
        val xhttpProfile = VlessUriParser.parse(
            "vless://9548ef84-b54d-41dc-b17c-9da21d52ba82@1.2.3.4:443" +
                "?security=reality&type=xhttp&sni=yandex.ru&pbk=KEY&spx=%2Fxyz" +
                "&path=%2Fxp&extra=%7B%22scMaxEachPostBytes%22%3A1000000%7D",
        )
        val json = JsonParser.parseString(XrayConfigBuilder.buildProbeConfig(xhttpProfile)).asJsonObject
        val stream = json.getAsJsonArray("outbounds")[0].asJsonObject.getAsJsonObject("streamSettings")
        assertEquals("/xyz", stream.getAsJsonObject("realitySettings").get("spiderX").asString)
        assertEquals(1000000, stream.getAsJsonObject("xhttpSettings").getAsJsonObject("extra").get("scMaxEachPostBytes").asInt)
    }

    @Test
    fun `live tunnel sets mobile-safe MTU, IPv4 DNS strategy, keepalive and LAN direct bypass`() {
        val json = JsonParser.parseString(XrayConfigBuilder.build(profile)).asJsonObject
        val tunSettings = json.getAsJsonArray("inbounds")[0].asJsonObject.getAsJsonObject("settings")
        assertEquals(1_280, tunSettings.get("MTU").asInt)

        val dns = json.getAsJsonObject("dns")
        assertEquals("UseIPv4", dns.get("queryStrategy").asString)
        val servers = dns.getAsJsonArray("servers").map { it.asString }
        assertTrue(servers.containsAll(listOf("1.1.1.1", "8.8.8.8", "9.9.9.9")))

        val sockopt = json.getAsJsonArray("outbounds")[0].asJsonObject
            .getAsJsonObject("streamSettings").getAsJsonObject("sockopt")
        assertEquals(30, sockopt.get("tcpKeepAliveInterval").asInt)
        assertEquals(60, sockopt.get("tcpKeepAliveIdle").asInt)

        val probeStream = JsonParser.parseString(XrayConfigBuilder.buildProbeConfig(profile)).asJsonObject
            .getAsJsonArray("outbounds")[0].asJsonObject.getAsJsonObject("streamSettings")
        assertFalse(probeStream.has("sockopt"))

        val rules = json.getAsJsonObject("routing").getAsJsonArray("rules").map { it.asJsonObject }
        assertTrue(rules.any { r ->
            r.get("outboundTag").asString == "direct" &&
                r.get("ip")?.asJsonArray?.any { it.asString == "192.168.0.0/16" } == true
        })
    }

    @Test
    fun `drops invalid VLESS flow on non-TCP transports`() {
        val wsWithFlow = VlessUriParser.parse(
            "vless://9548ef84-b54d-41dc-b17c-9da21d52ba82@1.2.3.4:443?security=tls&type=ws&sni=example.com&flow=xtls-rprx-vision#ws",
        )
        assertEquals(null, wsWithFlow.flow)
        val user = JsonParser.parseString(XrayConfigBuilder.buildProbeConfig(wsWithFlow)).asJsonObject
            .getAsJsonArray("outbounds")[0].asJsonObject
            .getAsJsonObject("settings").getAsJsonArray("vnext")[0].asJsonObject
            .getAsJsonArray("users")[0].asJsonObject
        assertFalse(user.has("flow"))
    }
}
