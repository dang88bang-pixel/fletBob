package dev.vaultlens.crypto

import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.params.Argon2Parameters
import org.bouncycastle.crypto.params.HKDFParameters
import java.security.SecureRandom

/**
 * Dual-Key-Schlüsselableitung nach Spezifikation:
 *
 * ```
 * K_pass  = Argon2id(passphrase, salt, 64 MiB, 3 Iterationen, 1 Thread)
 * K_master = HKDF-SHA256(ikm = K_hw_keystore || K_pass, salt = salt, info = "vaultlens/master/v1")
 * K_purpose = HKDF-SHA256(ikm = K_master, salt = 32 * 0x00, info = purpose)
 * ```
 *
 * Kein Tresorschlüssel hängt ausschließlich am Hardware-Keystore: fällt der
 * Keystore aus oder ist er kompromittiert, bleibt der Faktor Passphrase wirksam.
 */
object DualKeyDerivation {

    const val DEFAULT_MEMORY_KIB = 64 * 1024
    const val DEFAULT_ITERATIONS = 3
    const val DEFAULT_PARALLELISM = 1
    const val SALT_BYTES = 32
    const val KEY_BYTES = 32

    data class Argon2Params(
        val memoryKib: Int = DEFAULT_MEMORY_KIB,
        val iterations: Int = DEFAULT_ITERATIONS,
        val parallelism: Int = DEFAULT_PARALLELISM
    ) {
        init {
            require(memoryKib >= 8 * 1024) { "Argon2id benötigt mindestens 8 MiB" }
            require(iterations >= 1) { "Argon2id benötigt mindestens eine Iteration" }
            require(parallelism >= 1) { "Argon2id benötigt mindestens einen Thread" }
        }
    }

    fun randomSalt(): ByteArray = ByteArray(SALT_BYTES).also { SecureRandom().nextBytes(it) }

    fun derivePassphraseKey(
        passphrase: CharArray,
        salt: ByteArray,
        params: Argon2Params = Argon2Params()
    ): ByteArray {
        require(passphrase.isNotEmpty()) { "Passphrase darf nicht leer sein" }
        require(salt.size >= 16) { "Salt muss mindestens 16 Byte groß sein" }
        val builder = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
            .withVersion(Argon2Parameters.ARGON2_VERSION_13)
            .withIterations(params.iterations)
            .withMemoryAsKB(params.memoryKib)
            .withParallelism(params.parallelism)
            .withSalt(salt)
        val generator = Argon2BytesGenerator().apply { init(builder.build()) }
        val out = ByteArray(KEY_BYTES)
        generator.generateBytes(passphrase, out)
        return out
    }

    fun combine(keystoreSecret: ByteArray, passphraseKey: ByteArray, salt: ByteArray): ByteArray {
        require(keystoreSecret.size >= 16) { "Keystore-Secret zu kurz" }
        require(passphraseKey.size >= 16) { "Passphrase-Key zu kurz" }
        val ikm = ByteArray(keystoreSecret.size + passphraseKey.size)
        System.arraycopy(keystoreSecret, 0, ikm, 0, keystoreSecret.size)
        System.arraycopy(passphraseKey, 0, ikm, keystoreSecret.size, passphraseKey.size)
        val generator = HKDFBytesGenerator(SHA256Digest())
        generator.init(HKDFParameters(ikm, salt, "vaultlens/master/v1".toByteArray(Charsets.UTF_8)))
        val master = ByteArray(KEY_BYTES)
        generator.generateBytes(master, 0, master.size)
        wipe(ikm)
        return master
    }

    fun deriveSubkey(master: ByteArray, purpose: String): ByteArray {
        require(purpose.isNotBlank()) { "Purpose darf nicht leer sein" }
        require(master.size == KEY_BYTES) { "Master-Key muss 32 Byte groß sein" }
        val generator = HKDFBytesGenerator(SHA256Digest())
        generator.init(
            HKDFParameters(master, ByteArray(KEY_BYTES), "vaultlens/$purpose/v1".toByteArray(Charsets.UTF_8))
        )
        val out = ByteArray(KEY_BYTES)
        generator.generateBytes(out, 0, out.size)
        return out
    }

    fun wipe(vararg arrays: ByteArray?) {
        arrays.forEach { arr ->
            if (arr != null) java.util.Arrays.fill(arr, 0.toByte())
        }
    }
}
