package dev.vaultlens.model

import java.io.File
import java.io.InputStream
import java.security.MessageDigest

/**
 * Streaming-SHA-256 mit konstantem Speicherverbrauch. Wird für die Hash-Audit-Kette,
 * die Beweismittel-Erfassung und den Provenance-Export verwendet.
 */
object Sha256 {

    private const val BUFFER_SIZE = 64 * 1024

    fun hex(bytes: ByteArray): String = hex(bytes, 0, bytes.size)

    fun hex(bytes: ByteArray, offset: Int, length: Int): String {
        val digest = MessageDigest.getInstance("SHA-256")
        digest.update(bytes, offset, length)
        return toHex(digest.digest())
    }

    fun hex(text: String): String = hex(text.toByteArray(Charsets.UTF_8))

    fun ofStream(input: InputStream): String {
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(BUFFER_SIZE)
        while (true) {
            val read = input.read(buffer)
            if (read <= 0) break
            digest.update(buffer, 0, read)
        }
        return toHex(digest.digest())
    }

    fun ofFile(file: File): String = file.inputStream().use(::ofStream)

    fun toHex(bytes: ByteArray): String {
        val out = CharArray(bytes.size * 2)
        val digits = "0123456789abcdef"
        for (i in bytes.indices) {
            val v = bytes[i].toInt() and 0xFF
            out[i * 2] = digits[v ushr 4]
            out[i * 2 + 1] = digits[v and 0x0F]
        }
        return String(out)
    }

    /** Normalisiert Hex-Eingaben (Groß-/Kleinschreibung, Whitespace) für Vergleiche. */
    fun normalizeHex(value: String): String =
        value.filter { !it.isWhitespace() && it != ':' }.lowercase()
}
