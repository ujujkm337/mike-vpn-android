package com.mikevpn.client.autoconnect

import com.mikevpn.client.profile.VlessUriParser
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test

class VerifiedServerStoreTest {
    @BeforeEach
    fun reset() {
        VerifiedServerStore.clear()
        VerifiedServerStore.clearFailures()
    }

    @Test
    fun `sorts locally verified servers ascending by latency with localized labels and no raw ip`() {
        val slow = VlessUriParser.parse(
            "vless://11111111-1111-1111-1111-111111111111@198.51.100.10:443?security=tls&type=ws&sni=example.com#198.51.100.10:443",
        )
        val fast = VlessUriParser.parse(
            "vless://22222222-2222-2222-2222-222222222222@198.51.100.20:443?security=reality&pbk=abc&sni=max.ru&type=tcp#%F0%9F%87%A9%F0%9F%87%AA%20Germany%2C%20Frankfurt%20%7C%20%40spam_channel",
        )
        VerifiedServerStore.upsert(FoundNode(slow, "198.51.100.10", NodeFinder.PROBE_URLS[0], 5136L))
        VerifiedServerStore.upsert(FoundNode(fast, "198.51.100.20", NodeFinder.PROBE_URLS[0], 240L), isRuWhitelist = true)

        val list = VerifiedServerStore.servers.value
        assertEquals(2, list.size)
        assertEquals(240L, list[0].latencyMs)
        assertEquals("🇩🇪 Германия · Франкфурт", list[0].label)
        assertFalse(list[0].label.contains("spam_channel"))
        assertTrue(list[0].isRuWhitelist)
        assertEquals("REALITY", list[0].securityLabel)
        assertEquals("TCP", list[0].transportLabel)

        assertEquals(5136L, list[1].latencyMs)
        assertFalse(list[1].label.contains("198.51.100.10"))
        assertTrue(list[1].label.contains("Сервер #"))
        assertNotEquals(list[0].id, list[1].id)
        assertEquals(16, list[0].id.length)
    }

    @Test
    fun `disambiguates duplicate country labels cleanly`() {
        val a = VlessUriParser.parse(
            "vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?security=reality&pbk=a&sni=apple.com#04%20%F0%9F%87%B3%F0%9F%87%B1%2004%20%E2%80%A2%20%D0%BD%D0%B8%D0%B4%D0%B5%D1%80%D0%BB%D0%B0%D0%BD%D0%B4%D1%8B%20%231%20%7C%20mega%20%40bot",
        )
        val b = VlessUriParser.parse(
            "vless://22222222-2222-2222-2222-222222222222@198.51.100.2:443?security=reality&pbk=b&sni=apple.com#%F0%9F%87%B3%F0%9F%87%B1%20Netherlands",
        )
        val itemA = VerifiedServerStore.upsert(FoundNode(a, "198.51.100.1", NodeFinder.PROBE_URLS[0], 190L))
        val itemB = VerifiedServerStore.upsert(FoundNode(b, "198.51.100.2", NodeFinder.PROBE_URLS[0], 210L))
        assertEquals("🇳🇱 Нидерланды", itemA.label)
        assertEquals("🇳🇱 Нидерланды #2", itemB.label)
    }

    @Test
    fun `fastestFresh respects latency cap, exclusions and requireWhitelist`() {
        val wlSlow = VlessUriParser.parse(
            "vless://33333333-3333-3333-3333-333333333333@198.51.100.30:443?security=tls&sni=yandex.ru#RU",
        )
        val regularFast = VlessUriParser.parse(
            "vless://44444444-4444-4444-4444-444444444444@198.51.100.40:443?security=tls&sni=example.net#Fast",
        )
        VerifiedServerStore.upsert(FoundNode(wlSlow, "198.51.100.30", NodeFinder.PROBE_URLS[0], 900L), isRuWhitelist = true)
        val fastItem = VerifiedServerStore.upsert(FoundNode(regularFast, "198.51.100.40", NodeFinder.PROBE_URLS[0], 220L))

        assertEquals(220L, VerifiedServerStore.fastestFresh(maxLatencyMs = 1500L)?.latencyMs)
        assertEquals(900L, VerifiedServerStore.fastestFresh(maxLatencyMs = 1500L, requireWhitelist = true)?.latencyMs)
        assertNull(VerifiedServerStore.fastestFresh(excludedIdentities = setOf(fastItem.id), maxLatencyMs = 500L))

        VerifiedServerStore.markFailed(regularFast)
        assertTrue(fastItem.id in VerifiedServerStore.recentFailedIdentities())
        assertEquals(1, VerifiedServerStore.servers.value.size)
    }

    @Test
    fun `strips telegram spam urls handles and scraper hashes from labels`() {
        val spam = VlessUriParser.parse(
            "vless://55555555-5555-5555-5555-555555555555@198.51.100.50:443?security=tls&sni=vk.com#TELEGRAM---%40freevpn%20https%3A%2F%2Ft.me%2Fabc",
        )
        val finland = VlessUriParser.parse(
            "vless://66666666-6666-6666-6666-666666666666@198.51.100.60:443?security=tls&sni=example.com#%5BWL%5D%20Finland%20Helsinki%20%40bot",
        )
        val scraperHash = VlessUriParser.parse(
            "vless://77777777-7777-7777-7777-777777777777@198.51.100.70:443?security=tls&sni=example.com#4FreeIran-e3f8aece79",
        )
        val italy = VlessUriParser.parse(
            "vless://88888888-8888-8888-8888-888888888888@198.51.100.80:443?security=tls&sni=example.com#Tel%40V2rayng_Fast%20%F0%9F%87%AE%F0%9F%87%B9",
        )
        assertEquals("🇷🇺 RU-канал #7", VerifiedServerStore.cleanDisplayName(spam, fallbackNumber = 7, isRuWhitelist = true))
        assertEquals("🇫🇮 Финляндия · Хельсинки", VerifiedServerStore.cleanDisplayName(finland, fallbackNumber = 8, isRuWhitelist = false))
        assertEquals("🌐 Сервер #9", VerifiedServerStore.cleanDisplayName(scraperHash, fallbackNumber = 9, isRuWhitelist = false))
        assertEquals("🇮🇹 Италия", VerifiedServerStore.cleanDisplayName(italy, fallbackNumber = 10, isRuWhitelist = false))
        assertEquals("только что", VerifiedServerStore.formatAgeRu(10_000L, nowMillis = 45_000L))
        assertEquals("3 мин назад", VerifiedServerStore.formatAgeRu(0L, nowMillis = 185_000L))
    }
}
