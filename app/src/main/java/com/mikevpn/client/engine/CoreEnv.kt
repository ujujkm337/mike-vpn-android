package com.mikevpn.client.engine

import android.content.Context
import go.Seq
import libv2ray.Libv2ray
import java.io.File
import java.security.SecureRandom

/** One-time initialisation of the embedded Xray core (geodata + environment). */
internal object CoreEnv {
    private const val PREFS_NAME = "mikevpn_core"
    private const val KEY_XUDP_BASE = "xray_install_id"
    private const val XUDP_KEY_BYTES = 32
    private const val XUDP_KEY_ENCODED_LEN = 43
    private const val URL_SAFE_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

    private val lock = Any()
    private val secureRandom = SecureRandom()

    @Volatile
    private var initialised = false

    fun ensureInitialised(context: Context) {
        if (initialised) return
        synchronized(lock) {
            if (initialised) return
            val app = context.applicationContext
            val directory = File(app.filesDir, "xray-assets").apply { mkdirs() }
            listOf("geoip.dat", "geosite.dat").forEach { name ->
                val target = File(directory, name)
                if (!target.isFile || target.length() == 0L) {
                    val temporary = File(directory, "$name.tmp")
                    app.assets.open(name).use { input ->
                        temporary.outputStream().buffered().use { output -> input.copyTo(output) }
                    }
                    if (target.exists()) target.delete()
                    check(temporary.renameTo(target)) { "Xray data asset could not be installed" }
                }
            }
            Seq.setContext(app)
            Libv2ray.initCoreEnv(directory.absolutePath, xudpBaseKey(app))
            initialised = true
        }
    }

    /**
     * Xray-core's `xray.xudp.basekey` requires a 32-byte key encoded with unpadded URL-safe Base64
     * (Go `base64.RawURLEncoding`, 43 ASCII chars). Older builds stored a 36-char UUID string
     * (decoding to 27 bytes), which fails `platform.ReloadEnvSettings()` inside every `core.New()`.
     * Validate any persisted value and migrate invalid legacy values automatically.
     */
    private fun xudpBaseKey(context: Context): String {
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val existing = prefs.getString(KEY_XUDP_BASE, null)
        if (existing != null && isValidXudpBaseKey(existing)) return existing
        val generated = generateXudpBaseKey()
        prefs.edit().putString(KEY_XUDP_BASE, generated).apply()
        return generated
    }

    internal fun generateXudpBaseKey(random: SecureRandom = secureRandom): String {
        val bytes = ByteArray(XUDP_KEY_BYTES)
        random.nextBytes(bytes)
        return encodeRawUrlBase64(bytes)
    }

    internal fun isValidXudpBaseKey(value: String): Boolean {
        if (value.length != XUDP_KEY_ENCODED_LEN) return false
        for (index in value.indices) {
            val code = URL_SAFE_ALPHABET.indexOf(value[index])
            if (code < 0) return false
            // 32 bytes = 256 bits = 42 * 6 + 4 bits; the trailing 2 bits of char #43 must be zero.
            if (index == XUDP_KEY_ENCODED_LEN - 1 && (code and 0x03) != 0) return false
        }
        return true
    }

    /** Pure-Kotlin RFC 4648 §5 unpadded Base64 encoder (minSdk 24 and JVM test safe). */
    internal fun encodeRawUrlBase64(input: ByteArray): String {
        val out = StringBuilder((input.size * 4 + 2) / 3)
        var i = 0
        while (i < input.size) {
            val b0 = input[i++].toInt() and 0xFF
            out.append(URL_SAFE_ALPHABET[b0 ushr 2])
            if (i < input.size) {
                val b1 = input[i++].toInt() and 0xFF
                out.append(URL_SAFE_ALPHABET[((b0 and 0x03) shl 4) or (b1 ushr 4)])
                if (i < input.size) {
                    val b2 = input[i++].toInt() and 0xFF
                    out.append(URL_SAFE_ALPHABET[((b1 and 0x0F) shl 2) or (b2 ushr 6)])
                    out.append(URL_SAFE_ALPHABET[b2 and 0x3F])
                } else {
                    out.append(URL_SAFE_ALPHABET[(b1 and 0x0F) shl 2])
                }
            } else {
                out.append(URL_SAFE_ALPHABET[(b0 and 0x03) shl 4])
            }
        }
        return out.toString()
    }
}
