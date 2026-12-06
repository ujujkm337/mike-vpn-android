package com.mikevpn.client.data

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Encrypts the currently selected VLESS link with a non-exportable Android Keystore AES key. */
class ProfileVault(context: Context) {
    private val prefs = context.applicationContext.getSharedPreferences("mikevpn_profile_vault", Context.MODE_PRIVATE)

    @Synchronized
    fun saveSelectedUri(uri: String) {
        require(uri.length in 1..8_192)
        prefs.edit().putString(KEY_SELECTED_URI, encrypt(uri)).apply()
    }

    /** Most recent verified-working links (newest first), kept encrypted like the selected profile. */
    @Synchronized
    fun goodUris(): List<String> {
        val encoded = prefs.getString(KEY_GOOD_URIS, null) ?: return emptyList()
        val text = decrypt(encoded) ?: return emptyList()
        return text.split('\n').map(String::trim).filter { it.isNotEmpty() }
    }

    @Synchronized
    fun rememberGoodUri(uri: String) {
        require(uri.length in 1..8_192)
        val updated = (listOf(uri) + goodUris().filterNot { it == uri }).take(MAX_GOOD)
        prefs.edit().putString(KEY_GOOD_URIS, encrypt(updated.joinToString("\n"))).apply()
    }

    @Synchronized
    fun forgetGoodUri(uri: String) {
        val updated = goodUris().filterNot { it == uri }
        prefs.edit().apply {
            if (updated.isEmpty()) remove(KEY_GOOD_URIS) else putString(KEY_GOOD_URIS, encrypt(updated.joinToString("\n")))
        }.apply()
    }

    private fun encrypt(plain: String): String {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
        val encrypted = cipher.doFinal(plain.toByteArray(Charsets.UTF_8))
        return Base64.encodeToString(cipher.iv + encrypted, Base64.NO_WRAP)
    }

    private fun decrypt(encoded: String): String? = runCatching {
        val payload = Base64.decode(encoded, Base64.NO_WRAP)
        require(payload.size > GCM_IV_BYTES)
        val iv = payload.copyOfRange(0, GCM_IV_BYTES)
        val ciphertext = payload.copyOfRange(GCM_IV_BYTES, payload.size)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, getOrCreateKey(), GCMParameterSpec(GCM_TAG_BITS, iv))
        cipher.doFinal(ciphertext).toString(Charsets.UTF_8)
    }.getOrNull()

    @Synchronized
    fun selectedUri(): String? {
        val encoded = prefs.getString(KEY_SELECTED_URI, null) ?: return null
        return decrypt(encoded)
    }

    @Synchronized
    fun clear() {
        prefs.edit().remove(KEY_SELECTED_URI).apply()
    }

    private fun getOrCreateKey(): SecretKey {
        val store = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        (store.getKey(KEY_ALIAS, null) as? SecretKey)?.let { return it }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        generator.init(
            KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true)
                .build(),
        )
        return generator.generateKey()
    }

    private companion object {
        const val KEY_ALIAS = "com.mikevpn.client.profile.v1"
        const val ANDROID_KEYSTORE = "AndroidKeyStore"
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val KEY_SELECTED_URI = "selected_uri_encrypted"
        const val KEY_GOOD_URIS = "good_uris_encrypted"
        const val MAX_GOOD = 20
        const val GCM_IV_BYTES = 12
        const val GCM_TAG_BITS = 128
    }
}
