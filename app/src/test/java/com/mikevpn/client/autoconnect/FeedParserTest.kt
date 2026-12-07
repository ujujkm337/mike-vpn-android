package com.mikevpn.client.autoconnect

import com.mikevpn.client.engine.XrayConfigBuilder
import com.mikevpn.client.profile.VlessUriParser
import com.google.gson.JsonParser
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.File
import java.util.Random

class FeedParserTest {
    private val uuid1 = "9548ef84-b54d-41dc-b17c-9da21d52ba82"
    private val uuid2 = "2b2b2696-a761-4021-9c5a-aaaaaaaaaaaa"

    private fun reality(host: String, id: String) =
        "vless://$id@$host:443?security=reality&type=tcp&sni=site.example&pbk=KEY&fp=chrome&flow=xtls-rprx-vision#n-$host"

    private fun feed(vararg nodes: Pair<Int, String>): String {
        val items = nodes.joinToString(",") { (tier, uri) -> """{"tier":$tier,"uri":"$uri"}""" }
        return """{"schema_version":3,"nodes":[$items]}"""
    }

    @Test
    fun `parses tls and reality, drops plain none and duplicates`() {
        val body = feed(
            0 to reality("1.1.1.1", uuid1),
            0 to reality("1.1.1.1", uuid1),
            1 to "vless://$uuid2@2.2.2.2:443?security=tls&type=ws&sni=a.example&path=%2F#tls",
            1 to "vless://$uuid2@3.3.3.3:80?security=none&type=tcp#plain",
            1 to "not a link",
        )
        val result = FeedParser.parse(body)
        assertEquals(2, result.size)
        assertEquals(setOf("1.1.1.1", "2.2.2.2"), result.map { it.profile.server }.toSet())
    }

    @Test
    fun `rejects unknown schema`() {
        org.junit.jupiter.api.assertThrows<IllegalArgumentException> { FeedParser.parse("""{"schema_version":2,"nodes":[]}""") }
    }

    @Test
    fun `order puts verified links first, then lower tiers, and drops failed ones`() {
        val a = Candidate(VlessUriParser.parse(reality("10.0.0.1", uuid1)), tier = 2)
        val b = Candidate(VlessUriParser.parse(reality("10.0.0.2", uuid1)), tier = 0)
        val c = Candidate(VlessUriParser.parse(reality("10.0.0.3", uuid1)), tier = 1)
        val d = Candidate(VlessUriParser.parse(reality("10.0.0.4", uuid1)), tier = 0)
        val ordered = FeedParser.order(
            candidates = listOf(a, b, c, d),
            preferred = listOf(c.profile),
            excluded = setOf(FeedParser.identity(d.profile)),
            random = Random(1),
        )
        assertEquals(listOf("10.0.0.3", "10.0.0.2", "10.0.0.1"), ordered.map { it.profile.server })
    }

    @Test
    fun `probe config contains exactly the proxy outbound`() {
        val profile = VlessUriParser.parse(reality("10.0.0.1", uuid1))
        val config = JsonParser.parseString(XrayConfigBuilder.buildProbeConfig(profile)).asJsonObject
        val outbounds = config.getAsJsonArray("outbounds")
        assertEquals(1, outbounds.size())
        assertEquals("proxy", outbounds[0].asJsonObject.get("tag").asString)
        assertFalse(config.has("inbounds"))
    }

    @Test
    fun `bundled offline snapshot is valid and large enough`() {
        val file = File("src/main/assets/seed_nodes.json")
        assertTrue(file.isFile)
        assertTrue(FeedParser.parse(file.readText()).size >= 50)
    }

    @Test
    fun `feed verified links are probed first, fastest group first`() {
        val body = """{"schema_version":3,"nodes":[
            {"tier":0,"uri":"${reality("1.1.1.1", uuid1)}"},
            {"tier":1,"verified":true,"latency_ms":900,"uri":"${reality("2.2.2.2", uuid1)}"},
            {"tier":1,"verified":true,"latency_ms":80,"uri":"${reality("3.3.3.3", uuid1)}"}
        ]}"""
        val ordered = FeedParser.order(FeedParser.parse(body), emptyList(), emptySet(), Random(1))
        assertEquals(3, ordered.size)
        assertTrue(ordered[0].verified && ordered[1].verified)
        assertFalse(ordered[2].verified)
        assertEquals("1.1.1.1", ordered[2].profile.server)
    }

    @Test
    fun `order interleaves RU whitelist verified links ahead of Cloudflare saturation`() {
        val cfNodes = (1..10).joinToString(",") { i ->
            """{"tier":0,"verified":true,"latency_ms":${50 + i},"cf_sni":true,"uri":"vless://$uuid1@10.1.0.$i:443?security=tls&type=ws&sni=www.cloudflare.com#cf$i"}"""
        }
        val wlNodes = (1..4).joinToString(",") { i ->
            """{"tier":0,"verified":true,"latency_ms":${2200 + i},"ru_sni":true,"whitelist":true,"uri":"vless://$uuid1@10.2.0.$i:443?security=reality&type=tcp&sni=yandex.ru&pbk=KEY#wl$i"}"""
        }
        val parsed = FeedParser.parse("""{"schema_version":3,"nodes":[$cfNodes,$wlNodes]}""")
        val ordered = FeedParser.order(parsed, emptyList(), emptySet(), Random(7))
        assertEquals(14, ordered.size)
        val top6Servers = ordered.take(6).map { it.profile.server }
        assertTrue(top6Servers.count { it.startsWith("10.2.0.") } >= 4)
    }

    @Test
    fun `parse detects ru_sni and cf_sni automatically from SNI`() {
        val body = """{"schema_version":3,"nodes":[
            {"tier":0,"uri":"vless://$uuid1@10.3.0.1:443?security=reality&type=tcp&sni=ads.x5.ru&pbk=KEY#x5"},
            {"tier":0,"uri":"vless://$uuid1@10.3.0.2:443?security=tls&type=ws&sni=test.pages.dev#cf"}
        ]}"""
        val parsed = FeedParser.parse(body)
        assertTrue(parsed[0].ruSni)
        assertTrue(parsed[0].whitelist)
        assertFalse(parsed[0].cfSni)
        assertTrue(parsed[1].cfSni)
        assertFalse(parsed[1].ruSni)
    }
    @Test
    fun `detects Cloudflare IPv4 CIDRs and deprioritizes domains resolving to Cloudflare`() {
        assertTrue(FeedParser.isCloudflareIp("104.17.145.43"))
        assertTrue(FeedParser.isCloudflareIp("172.67.168.169"))
        assertTrue(FeedParser.isCloudflareIp("162.159.135.234"))
        assertTrue(FeedParser.isCloudflareIp("188.114.98.1"))
        assertFalse(FeedParser.isCloudflareIp("172.63.255.255"))
        assertFalse(FeedParser.isCloudflareIp("51.250.1.1"))
        assertFalse(FeedParser.isCloudflareIp("not-an-ip"))

        val body = """{"schema_version":3,"nodes":[
            {"tier":0,"verified":true,"ru_sni":true,"uri":"vless://$uuid1@51.250.1.1:443?security=reality&type=tcp&sni=yandex.ru&pbk=KEY#ru"},
            {"tier":0,"verified":true,"uri":"vless://$uuid1@edge.example.org:443?security=tls&type=ws&sni=edge.example.org#dom"},
            {"tier":0,"verified":false,"ru_sni":true,"uri":"vless://$uuid1@95.163.1.1:443?security=reality&type=tcp&sni=vk.ru&pbk=KEY#unvru"}
        ]}"""
        val parsed = FeedParser.parse(body)
        assertEquals(0, FeedParser.priorityBucket(parsed[0], "51.250.1.1"))
        // Domain without cf_sni still drops to Cloudflare bucket when DNS resolves to 104.16.x.x
        assertEquals(8, FeedParser.priorityBucket(parsed[1], "104.16.5.5"))
        // Clean non-CF TLS stays ahead of Cloudflare
        assertEquals(5, FeedParser.priorityBucket(parsed[1], "203.0.113.10"))
        // Unverified RU-SNI ranks ahead of general TLS so RU-only relays are tested promptly
        assertEquals(3, FeedParser.priorityBucket(parsed[2], "95.163.1.1"))
    }

    @Test
    fun `whitelistOnly mode restricts strictly to non-Cloudflare RU and whitelist relays`() {
        val body = """{"schema_version":3,"nodes":[
            {"tier":0,"verified":true,"ru_sni":true,"whitelist":true,"uri":"vless://$uuid1@51.250.1.1:443?security=reality&type=tcp&sni=yandex.ru&pbk=KEY#ru-ver"},
            {"tier":0,"verified":false,"ru_sni":true,"whitelist":true,"uri":"vless://$uuid1@51.250.1.2:443?security=reality&type=tcp&sni=vk.ru&pbk=KEY#ru-unv"},
            {"tier":0,"verified":true,"whitelist":true,"uri":"vless://$uuid1@104.16.1.1:443?security=tls&type=ws&sni=example.com#cf-fake-wl"},
            {"tier":0,"verified":true,"uri":"vless://$uuid1@198.51.100.9:443?security=reality&type=tcp&sni=www.apple.com&pbk=KEY#eu-regular"}
        ]}"""
        val parsed = FeedParser.parse(body)
        val wlOrder = FeedParser.order(parsed, emptyList(), emptySet(), Random(1), whitelistOnly = true)
        assertEquals(listOf("51.250.1.1", "51.250.1.2"), wlOrder.map { it.profile.server })
        assertEquals(0, FeedParser.priorityBucket(wlOrder[0], "51.250.1.1", whitelistOnly = true))
        assertEquals(1, FeedParser.priorityBucket(wlOrder[1], "51.250.1.2", whitelistOnly = true))
        // Post-DNS Cloudflare resolution disqualifies even a whitelist-tagged domain.
        assertFalse(FeedParser.isWhitelistEligible(wlOrder[0], "172.67.10.20"))
    }
}
