package dev.vaultlens.provenance

import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer as BcEd25519Signer
import java.io.File
import java.security.SecureRandom
import java.util.Base64

/**
 * Detached-Ed25519-Signaturen für Fall-Manifeste.
 *
 * Private Schlüssel bestehen aus dem 32-Byte-Seed und können – falls der Nutzer
 * das ausdrücklich wählt – in einer Datei im App-Tresor liegen. Verifiziert wird
 * ausschließlich mit dem öffentlichen Schlüssel, sodass Zeitstempel-Dienste und
 * Dritte die Signatur unabhängig prüfen können.
 */
class Ed25519Signer(private val seed: ByteArray) {

    companion object {
        const val SEED_BYTES = 32

        fun generate(): Ed25519Signer =
            Ed25519Signer(ByteArray(SEED_BYTES).also { SecureRandom().nextBytes(it) })

        fun fromBase64(encoded: String): Ed25519Signer =
            Ed25519Signer(Base64.getDecoder().decode(encoded))

        fun loadOrCreate(file: File): Ed25519Signer {
            if (file.isFile && file.length() == SEED_BYTES.toLong()) {
                return Ed25519Signer(file.readBytes())
            }
            val signer = generate()
            file.parentFile?.mkdirs()
            file.writeBytes(signer.seedBytes())
            runCatching { file.setReadable(false, false); file.setReadable(true, true) }
            return signer
        }

        fun verify(publicKeyBase64: String, message: ByteArray, signatureBase64: String): Boolean {
            val publicKey = Ed25519PublicKeyParameters(Base64.getDecoder().decode(publicKeyBase64), 0)
            val signer = BcEd25519Signer()
            signer.init(false, publicKey)
            signer.update(message, 0, message.size)
            return signer.verifySignature(Base64.getDecoder().decode(signatureBase64))
        }
    }

    init {
        require(seed.size == SEED_BYTES) { "Ed25519-Seed muss 32 Byte groß sein" }
    }

    private val privateKey = Ed25519PrivateKeyParameters(seed, 0)
    private val publicKey = privateKey.generatePublicKey()

    fun seedBytes(): ByteArray = seed.copyOf()

    fun publicKeyBase64(): String = Base64.getEncoder().encodeToString(publicKey.encoded)

    fun publicKeyBytes(): ByteArray = publicKey.encoded

    fun sign(message: ByteArray): String {
        val signer = BcEd25519Signer()
        signer.init(true, privateKey)
        signer.update(message, 0, message.size)
        return Base64.getEncoder().encodeToString(signer.generateSignature())
    }

    fun sign(text: String): String = sign(text.toByteArray(Charsets.UTF_8))

    fun verify(message: ByteArray, signatureBase64: String): Boolean =
        verify(publicKeyBase64(), message, signatureBase64)

    /** Löscht den Seed im Speicher (der Schlüssel bleibt bis zum Prozessende gültig). */
    fun wipeSeed() {
        java.util.Arrays.fill(seed, 0.toByte())
    }
}
