package com.clipbridge.android.storage

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Encrypts the 128-bit offline pairing PSK using AndroidKeyStore AES-256-GCM
 * before saving to private SharedPreferences.
 */
class PskStore(context: Context) {
    private val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    fun savePsk(psk: ByteArray) {
        val secretKey = getOrCreateMasterKey()
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, secretKey)
        val iv = cipher.iv
        val ciphertext = cipher.doFinal(psk)

        prefs.edit()
            .putString(KEY_PSK_IV, Base64.encodeToString(iv, Base64.NO_WRAP))
            .putString(KEY_PSK_DATA, Base64.encodeToString(ciphertext, Base64.NO_WRAP))
            .apply()
    }

    fun loadPsk(): ByteArray? {
        val ivStr = prefs.getString(KEY_PSK_IV, null) ?: return null
        val dataStr = prefs.getString(KEY_PSK_DATA, null) ?: return null
        return try {
            val iv = Base64.decode(ivStr, Base64.NO_WRAP)
            val ciphertext = Base64.decode(dataStr, Base64.NO_WRAP)
            val secretKey = getOrCreateMasterKey()
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(128, iv))
            cipher.doFinal(ciphertext)
        } catch (_: Exception) {
            null
        }
    }

    fun clearAll() {
        prefs.edit().clear().apply()
    }

    fun saveLastDevice(address: String, name: String) {
        prefs.edit()
            .putString(KEY_LAST_ADDR, address)
            .putString(KEY_LAST_NAME, name)
            .apply()
    }

    fun clearLastDevice() {
        prefs.edit()
            .remove(KEY_LAST_ADDR)
            .remove(KEY_LAST_NAME)
            .apply()
    }

    fun getLastDeviceAddress(): String? = prefs.getString(KEY_LAST_ADDR, null)

    fun getLastDeviceName(): String? = prefs.getString(KEY_LAST_NAME, null)

    private fun getOrCreateMasterKey(): SecretKey {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val existing = ks.getKey(KEY_ALIAS, null) as? SecretKey
        if (existing != null) return existing

        val keyGen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
        keyGen.init(spec)
        return keyGen.generateKey()
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val KEY_ALIAS = "ClipBridgePskMasterKeyV2"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val PREFS_NAME = "clipbridge_secure_prefs"
        private const val KEY_PSK_IV = "psk_iv"
        private const val KEY_PSK_DATA = "psk_data"
        private const val KEY_LAST_ADDR = "last_device_address"
        private const val KEY_LAST_NAME = "last_device_name"
    }
}
