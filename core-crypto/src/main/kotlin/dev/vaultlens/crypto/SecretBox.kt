package dev.vaultlens.crypto

import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Verschlüsselte Ablage kleiner Geheimnisse (Session-Keys, Token) mit
 * AES-256-GCM (JCE/Conscrypt, kein zusätzlicher Krypto-Stack).
 *
 * Format: `nonce(12 Byte) || ciphertext || tag(16 Byte)`, Base64-kodiert.
 * Der Kontext wird als AAD gebunden, damit ein Geheimnis nicht zwischen
 * Zwecken verschoben werden kann.
 */
class SecretBox(masterKey: ByteArray) {

    private val key = SecretKeySpec(
        DualKeyDerivation.deriveSubkey(masterKey, "secretbox"),
        "AES"
    )
    private val random = SecureRandom()

    fun seal(plaintext: String, context: String): String {
        require(context.isNotBlank()) { "Kontext (AAD) darf nicht leer sein" }
        val nonce = ByteArray(NONCE_BYTES).also { random.nextBytes(it) }
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(TAG_BITS, nonce))
        cipher.updateAAD(context.toByteArray(Charsets.UTF_8))
        val ciphertext = cipher.doFinal(plaintext.toByteArray(Charsets.UTF_8))
        val out = ByteArray(nonce.size + ciphertext.size)
        System.arraycopy(nonce, 0, out, 0, nonce.size)
        System.arraycopy(ciphertext, 0, out, nonce.size, ciphertext.size)
        return Base64.getEncoder().encodeToString(out)
    }

    fun open(sealedBase64: String, context: String): String {
        val data = Base64.getDecoder().decode(sealedBase64)
        require(data.size > NONCE_BYTES + TAG_BITS / 8) { "Geheimnis ist zu kurz oder beschädigt." }
        val nonce = data.copyOfRange(0, NONCE_BYTES)
        val ciphertext = data.copyOfRange(NONCE_BYTES, data.size)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BITS, nonce))
        cipher.updateAAD(context.toByteArray(Charsets.UTF_8))
        val plain = cipher.doFinal(ciphertext)
        return String(plain, Charsets.UTF_8)
    }

    companion object {
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val NONCE_BYTES = 12
        private const val TAG_BITS = 128

        /** Maskierte Anzeige: nur die ersten und letzten zwei Zeichen bleiben sichtbar. */
        fun mask(secret: String): String {
            if (secret.length <= 6) return "•".repeat(secret.length)
            return secret.take(2) + "•".repeat((secret.length - 4).coerceAtMost(40)) + secret.takeLast(2)
        }
    }
}
