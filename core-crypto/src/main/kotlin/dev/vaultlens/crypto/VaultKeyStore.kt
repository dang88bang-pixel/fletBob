package dev.vaultlens.crypto

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Hardware-gestützter Key-Encryption-Key im AndroidKeyStore (AES-256-GCM).
 *
 * Der KEK verschlüsselt ausschließlich das zufällige Keystore-Secret des
 * Dual-Key-Verfahrens. `setInvalidatedByBiometricEnrollment(true)` sorgt dafür,
 * dass eine Änderung der hinterlegten Biometrie alle Tresorschlüssel ungültig macht.
 */
class VaultKeyStore(private val alias: String = "vaultlens.dual.key.v1") {

    companion object {
        private const val PROVIDER = "AndroidKeyStore"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val TAG_BITS = 128
        const val IV_BYTES = 12
    }

    private val keyStore: KeyStore = KeyStore.getInstance(PROVIDER).apply { load(null) }

    fun hasKey(): Boolean = keyStore.containsAlias(alias)

    fun createKey(requireBiometric: Boolean = true) {
        if (hasKey()) return
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER)
        val builder = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)

        if (requireBiometric) {
            builder.setUserAuthenticationRequired(true)
            builder.setInvalidatedByBiometricEnrollment(true)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                // Auth-Gültigkeit 0 = Freigabe gilt für genau eine Operation.
                builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
            } else {
                @Suppress("DEPRECATION")
                builder.setUserAuthenticationValidityDurationSeconds(-1)
            }
        }
        generator.init(builder.build())
        generator.generateKey()
    }

    fun secretKey(): SecretKey {
        val entry = keyStore.getEntry(alias, null) as? KeyStore.SecretKeyEntry
            ?: throw IllegalStateException("Keystore-Schlüssel '$alias' fehlt. Erst createKey() ausführen.")
        return entry.secretKey
    }

    /**
     * Liefert einen Cipher, dessen `doFinal` vom Keystore erst nach erfolgreicher
     * Biometrie freigegeben wird. Für die CryptoObject-Übergabe an BiometricPrompt
     * muss der Cipher vorab initialisiert sein – das ist hier der Fall.
     */
    fun newEncryptCipher(): Cipher {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, secretKey())
        return cipher
    }

    fun newDecryptCipher(iv: ByteArray): Cipher {
        require(iv.size == IV_BYTES) { "GCM-IV muss $IV_BYTES Byte lang sein" }
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, secretKey(), GCMParameterSpec(TAG_BITS, iv))
        return cipher
    }

    fun deleteKey() {
        if (hasKey()) keyStore.deleteEntry(alias)
    }

    fun isPermanentlyInvalidated(error: Throwable): Boolean =
        generateSequence<Throwable>(error) { it.cause }.any { it is KeyPermanentlyInvalidatedException }
}
