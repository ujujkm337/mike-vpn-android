package com.mikevpn.client.engine

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.security.SecureRandom
import java.util.Base64
import java.util.UUID

class CoreEnvTest {
    @Test
    fun `generated XUDP base key is 43-char unpadded URL-safe base64 decoding to 32 bytes`() {
        val random = SecureRandom()
        repeat(20) {
            val key = CoreEnv.generateXudpBaseKey(random)
            assertEquals(43, key.length)
            assertFalse('=' in key)
            assertFalse('+' in key)
            assertFalse('/' in key)
            assertFalse('\n' in key)
            assertTrue(CoreEnv.isValidXudpBaseKey(key))
            val decoded = Base64.getUrlDecoder().decode(key)
            assertEquals(32, decoded.size)
            assertEquals(key, Base64.getUrlEncoder().withoutPadding().encodeToString(decoded))
        }
    }

    @Test
    fun `encodeRawUrlBase64 matches standard RFC 4648 URL encoder without padding`() {
        for (len in listOf(0, 1, 2, 3, 16, 31, 32, 33)) {
            val bytes = ByteArray(len) { ((it * 37 + 11) and 0xFF).toByte() }
            val expected = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
            val actual = CoreEnv.encodeRawUrlBase64(bytes)
            assertEquals(expected, actual)
            assertArrayEquals(bytes, Base64.getUrlDecoder().decode(actual))
        }
    }

    @Test
    fun `legacy UUID strings and malformed keys are rejected so upgrades migrate automatically`() {
        assertFalse(CoreEnv.isValidXudpBaseKey(UUID.randomUUID().toString()))
        assertFalse(CoreEnv.isValidXudpBaseKey("9548ef84-b54d-41dc-b17c-9da21d52ba82"))
        assertFalse(CoreEnv.isValidXudpBaseKey(""))
        // Padded 44-char key
        val padded = Base64.getUrlEncoder().encodeToString(ByteArray(32))
        assertFalse(CoreEnv.isValidXudpBaseKey(padded))
        // Trailing newline
        val withNewline = CoreEnv.generateXudpBaseKey() + "\n"
        assertFalse(CoreEnv.isValidXudpBaseKey(withNewline))
        // Standard base64 characters '+' / '/'
        assertFalse(CoreEnv.isValidXudpBaseKey("A".repeat(42) + "+"))
        // Non-canonical trailing padding bits on 43rd char ('B' has low bit 1)
        assertFalse(CoreEnv.isValidXudpBaseKey("A".repeat(42) + "B"))
        // Canonical 32 zero bytes -> 43 'A's
        assertTrue(CoreEnv.isValidXudpBaseKey("A".repeat(43)))
    }
}
