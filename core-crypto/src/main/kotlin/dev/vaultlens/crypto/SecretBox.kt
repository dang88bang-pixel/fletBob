package dev.vaultlens.crypto

import com.google.crypto.tink.aead.AesGcmJce
import java.util.Base64

/**
 * Verschlüsselte Ablage kleiner Geheimnisse (Session-Keys, Mnemonic-Fragmente)
 * mit AES-256-GCM über Tink. Der Schlüssel wird aus dem Dual-Key-Master
 * abgeleitet; das Geheimnis verlässt das Gerät nie.
 */
class SecretBox(masterKey: ByteArray) {

    private val aead = AesGcmJce(DualKeyDerivation.deriveSubkey(masterKey, "secretbox"))

    fun seal(plaintext: String, context: String): String {
        require(context.isNotBlank()) { "Kontext (AAD) darf nicht leer sein" }
        val ct = aead.encrypt(plaintext.toByteArray(Charsets.UTF_8), context.toByteArray(Charsets.UTF_8))
        return Base64.getEncoder().encodeToString(ct)
    }

    fun open(sealedBase64: String, context: String): String {
        val ct = Base64.getDecoder().decode(sealedBase64)
        val plain = aead.decrypt(ct, context.toByteArray(Charsets.UTF_8))
        return String(plain, Charsets.UTF_8)
    }

    companion object {
        /** Maskierte Anzeige: nur die ersten und letzten zwei Zeichen bleiben sichtbar. */
        fun mask(secret: String): String {
            if (secret.length <= 6) return "•".repeat(secret.length)
            return secret.take(2) + "•".repeat((secret.length - 4).coerceAtMost(40)) + secret.takeLast(2)
        }
    }
}
