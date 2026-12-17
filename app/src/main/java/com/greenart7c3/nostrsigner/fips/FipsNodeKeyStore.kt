package com.greenart7c3.nostrsigner.fips

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.core.content.edit
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

class FipsNodeKeyStore(context: Context) {
    private val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    var enabled: Boolean
        get() = prefs.getBoolean(ENABLED, false)
        set(value) {
            prefs.edit { putBoolean(ENABLED, value) }
        }

    val doorToken: String
        get() = prefs.getString(DOOR_TOKEN, null) ?: newDoorToken().also { token -> prefs.edit { putString(DOOR_TOKEN, token) } }

    private fun newDoorToken(): String = ByteArray(DOOR_TOKEN_BYTES).also(SecureRandom()::nextBytes).joinToString("") { "%02x".format(it) }

    fun loadOrCreate(generate: () -> String?): String? {
        load()?.let { return it }
        val fresh = generate() ?: return null
        prefs.edit { putString(NODE_KEY, encrypt(fresh)) }
        return fresh
    }

    fun forget() {
        prefs.edit {
            remove(NODE_KEY)
            putBoolean(ENABLED, false)
        }
        runCatching { keyStore().deleteEntry(ALIAS) }
    }

    private fun load(): String? {
        val stored = prefs.getString(NODE_KEY, null) ?: return null
        return runCatching { decrypt(stored) }.getOrElse {
            prefs.edit { remove(NODE_KEY) }
            null
        }
    }

    private fun encrypt(plain: String): String {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, secretKey())
        val sealed = cipher.iv + cipher.doFinal(plain.toByteArray(Charsets.UTF_8))
        return Base64.encodeToString(sealed, Base64.NO_WRAP)
    }

    private fun decrypt(stored: String): String {
        val sealed = Base64.decode(stored, Base64.NO_WRAP)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, secretKey(), GCMParameterSpec(TAG_BITS, sealed, 0, IV_BYTES))
        return String(cipher.doFinal(sealed, IV_BYTES, sealed.size - IV_BYTES), Charsets.UTF_8)
    }

    private fun keyStore(): KeyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

    private fun secretKey(): SecretKey {
        (keyStore().getKey(ALIAS, null) as? SecretKey)?.let { return it }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        generator.init(
            KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(KEY_BITS)
                .build(),
        )
        return generator.generateKey()
    }

    private companion object {
        const val PREFS = "fips_bunker"
        const val ENABLED = "enabled"
        const val NODE_KEY = "node_key"
        const val DOOR_TOKEN = "door_token"
        const val DOOR_TOKEN_BYTES = 16
        const val ALIAS = "AMBER_FIPS_NODE_KEY"
        const val ANDROID_KEYSTORE = "AndroidKeyStore"
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val IV_BYTES = 12
        const val TAG_BITS = 128
        const val KEY_BITS = 256
    }
}
