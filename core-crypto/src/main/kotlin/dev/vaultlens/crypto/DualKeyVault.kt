package dev.vaultlens.crypto

import android.content.Context
import android.util.Base64
import java.security.SecureRandom
import java.util.Arrays
import javax.crypto.Cipher

/**
 * Dual-Key-Tresor: Keystore-Secret (biometrisch geschützt) + Argon2id-Passphrase.
 *
 * Das Keystore-Secret liegt ausschließlich AES-256-GCM-verschlüsselt in den
 * App-Preferences. Während Initialisierung und Entsperrung existiert es nur im
 * Arbeitsspeicher der jeweiligen Session und wird nach Gebrauch genullt.
 */
class DualKeyVault(
    context: Context,
    private val keyStore: VaultKeyStore = VaultKeyStore(),
    private val prefsName: String = "vaultlens.dual.key"
) {

    data class UnlockMaterial(val salt: ByteArray, val iv: ByteArray, val ciphertext: ByteArray)

    /** Erste Einrichtung: Cipher für BiometricPrompt + Klartext-Secret im RAM. */
    inner class InitializationSession internal constructor(
        val salt: ByteArray,
        val cipher: Cipher,
        private val secret: ByteArray
    ) {
        fun complete(
            passphrase: CharArray,
            params: DualKeyDerivation.Argon2Params = DualKeyDerivation.Argon2Params()
        ): ByteArray {
            try {
                val ciphertext = cipher.doFinal(secret)
                persist(salt, cipher.iv, ciphertext)
                return deriveMasterKey(passphrase, salt, secret, params)
            } finally {
                Arrays.fill(secret, 0.toByte())
            }
        }

        fun abort() {
            Arrays.fill(secret, 0.toByte())
        }
    }

    /** Entsperrung: das Keystore-Secret wird erst durch `doFinal` freigegeben. */
    inner class UnlockSession internal constructor(
        val cipher: Cipher,
        private val material: UnlockMaterial
    ) {
        fun complete(
            passphrase: CharArray,
            params: DualKeyDerivation.Argon2Params = DualKeyDerivation.Argon2Params()
        ): ByteArray {
            val secret = cipher.doFinal(material.ciphertext)
            require(secret.size == 32) { "Ungültige Länge des Keystore-Secrets" }
            return try {
                deriveMasterKey(passphrase, material.salt, secret, params)
            } finally {
                Arrays.fill(secret, 0.toByte())
            }
        }
    }

    private val prefs = context.applicationContext.getSharedPreferences(prefsName, Context.MODE_PRIVATE)

    fun isInitialized(): Boolean =
        prefs.contains(KEY_SALT) && prefs.contains(KEY_IV) && prefs.contains(KEY_CIPHERTEXT)

    fun beginInitialization(): InitializationSession {
        require(!isInitialized()) { "Tresor ist bereits initialisiert." }
        keyStore.createKey(requireBiometric = true)
        val salt = DualKeyDerivation.randomSalt()
        val secret = ByteArray(32).also { SecureRandom().nextBytes(it) }
        return InitializationSession(salt, keyStore.newEncryptCipher(), secret)
    }

    fun beginUnlock(): UnlockSession {
        val material = readMaterial()
        return UnlockSession(keyStore.newDecryptCipher(material.iv), material)
    }

    fun deriveMasterKey(
        passphrase: CharArray,
        salt: ByteArray,
        keystoreSecret: ByteArray,
        params: DualKeyDerivation.Argon2Params = DualKeyDerivation.Argon2Params()
    ): ByteArray {
        val passKey = DualKeyDerivation.derivePassphraseKey(passphrase, salt, params)
        return try {
            DualKeyDerivation.combine(keystoreSecret, passKey, salt)
        } finally {
            DualKeyDerivation.wipe(passKey)
        }
    }

    fun destroy() {
        prefs.edit().clear().commit()
        keyStore.deleteKey()
    }

    private fun readMaterial(): UnlockMaterial {
        val salt = decode(KEY_SALT) ?: throw IllegalStateException("Tresor nicht initialisiert.")
        val iv = decode(KEY_IV) ?: throw IllegalStateException("Tresor nicht initialisiert.")
        val ct = decode(KEY_CIPHERTEXT) ?: throw IllegalStateException("Tresor nicht initialisiert.")
        return UnlockMaterial(salt, iv, ct)
    }

    private fun persist(salt: ByteArray, iv: ByteArray, ciphertext: ByteArray) {
        prefs.edit()
            .putString(KEY_SALT, Base64.encodeToString(salt, Base64.NO_WRAP))
            .putString(KEY_IV, Base64.encodeToString(iv, Base64.NO_WRAP))
            .putString(KEY_CIPHERTEXT, Base64.encodeToString(ciphertext, Base64.NO_WRAP))
            .commit()
    }

    private fun decode(key: String): ByteArray? =
        prefs.getString(key, null)?.let { Base64.decode(it, Base64.NO_WRAP) }

    private companion object {
        const val KEY_SALT = "salt"
        const val KEY_IV = "iv"
        const val KEY_CIPHERTEXT = "ciphertext"
    }
}
