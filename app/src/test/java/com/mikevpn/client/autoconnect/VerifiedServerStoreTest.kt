package com.mikevpn.client.autoconnect

import com.mikevpn.client.profile.VlessUriParser
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test

class VerifiedServerStoreTest {
    @BeforeEach
    fun reset() {
        VerifiedServerStore.clear()
    }

    @Test
    fun `sorts locally verified servers ascending by latency and omits raw uri or ip`() {
        val slow = VlessUriParser.parse(
            "vless://11111111-1111-1111-1111-111111111111@198.51.100.10:443?security=tls&type=ws&sni=example.com#198.51.100.10:443",
        )
        val fast = VlessUriParser.parse(
            "vless://22222222-2222-2222-2222-222222222222@198.51.100.20:443?security=reality&pbk=abc&sni=max.ru&type=tcp#%F0%9F%87%A9%F0%9F%87%AA%20Germany%20%7C%20%40spam_channel",
        )
        VerifiedServerStore.upsert(FoundNode(slow, "198.51.100.10", NodeFinder.PROBE_URLS[0], 5136L))
        VerifiedServerStore.upsert(FoundNode(fast, "198.51.100.20", NodeFinder.PROBE_URLS[0], 240L), isRuWhitelist = true)

        val list = VerifiedServerStore.servers.value
        assertEquals(2, list.size)
        assertEquals(240L, list[0].latencyMs)
        assertTrue(list[0].label.contains("Germany"))
        assertFalse(list[0].label.contains("spam_channel"))
        assertTrue(list[0].isRuWhitelist)
        assertEquals("REALITY", list[0].securityLabel)
        assertEquals("TCP", list[0].transportLabel)

        assertEquals(5136L, list[1].latencyMs)
        assertFalse(list[1].label.contains("198.51.100.10"))
        assertTrue(list[1].label.startsWith("Сервер #"))
        assertNotEquals(list[0].id, list[1].id)
        assertEquals(16, list[0].id.length)
    }

    @Test
    fun `fastestFresh respects latency cap and exclusions`() {
        val slow = VlessUriParser.parse(
            "vless://33333333-3333-3333-3333-333333333333@198.51.100.30:443?security=tls&sni=example.org#Slow",
        )
        val fast = VlessUriParser.parse(
            "vless://44444444-4444-4444-4444-444444444444@198.51.100.40:443?security=tls&sni=example.net#Fast",
        )
        VerifiedServerStore.upsert(FoundNode(slow, "198.51.100.30", NodeFinder.PROBE_URLS[0], 3200L))
        val fastItem = VerifiedServerStore.upsert(FoundNode(fast, "198.51.100.40", NodeFinder.PROBE_URLS[0], 420L))

        assertEquals(420L, VerifiedServerStore.fastestFresh(maxLatencyMs = 1500L)?.latencyMs)
        assertEquals(null, VerifiedServerStore.fastestFresh(excludedIdentities = setOf(fastItem.id), maxLatencyMs = 1500L))
        assertEquals(3200L, VerifiedServerStore.fastestFresh(excludedIdentities = setOf(fastItem.id))?.latencyMs)
    }

    @Test
    fun `strips telegram spam urls and handles from server labels`() {
        val p1 = VlessUriParser.parse(
            "vless://55555555-5555-5555-5555-555555555555@198.51.100.50:443?security=tls&sni=vk.com#TELEGRAM---%40freevpn%20https%3A%2F%2Ft.me%2Fabc",
        )
        val p2 = VlessUriParser.parse(
            "vless://66666666-6666-6666-6666-666666666666@198.51.100.60:443?security=tls&sni=example.com#%5BWL%5D%20Finland%20Helsinki%20%40bot",
        )
        assertEquals("RU-канал #7", VerifiedServerStore.cleanDisplayName(p1, fallbackNumber = 7, isRuWhitelist = true))
        assertEquals("Finland Helsinki", VerifiedServerStore.cleanDisplayName(p2, fallbackNumber = 8, isRuWhitelist = false))
    }
}
