package dev.vaultlens.crypto

import java.io.EOFException
import java.io.InputStream
import java.io.OutputStream
import java.nio.ByteBuffer
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Chunked-AEAD-Container (`.vlenc`) für große Quarantäne-Dateien.
 *
 * Aufbau:
 * ```
 * Magic  6 Byte  "VLENC1"
 * Version 1 Byte 0x01
 * Chunk   4 Byte (big endian, 64 KiB)
 * Nonce  12 Byte (8 Byte Zufall || 4 Byte Chunk-Index)
 * Chunks: Index u32 || Länge u32 || Ciphertext (Länge + 16 Byte Tag)
 * Terminator: Index || 0x00000000 || 16 Byte Tag über AAD "FINAL"
 * ```
 *
 * Der Index ist Bestandteil der Nonce und der AAD. Dadurch sind Umsortieren,
 * Löschen und Abschneiden einzelner Chunks kryptografisch erkennbar.
 */
object ChunkedFileCipher {

    private val MAGIC = byteArrayOf('V'.code.toByte(), 'L'.code.toByte(), 'E'.code.toByte(), 'N'.code.toByte(), 'C'.code.toByte(), '1'.code.toByte())
    private const val VERSION: Byte = 1
    private const val CHUNK_SIZE = 64 * 1024
    private const val TAG_BITS = 128
    private const val TAG_BYTES = TAG_BITS / 8
    private const val NONCE_BYTES = 12
    private const val HEADER_BYTES = 6 + 1 + 4 + NONCE_BYTES

    fun encrypt(input: InputStream, output: OutputStream, key: ByteArray) {
        require(key.size == 32) { "AES-256 benötigt einen 32-Byte-Schlüssel" }
        val baseNonce = ByteArray(NONCE_BYTES).also { SecureRandom().nextBytes(it) }
        val header = ByteBuffer.allocate(HEADER_BYTES)
            .put(MAGIC)
            .put(VERSION)
            .putInt(CHUNK_SIZE)
            .put(baseNonce)
            .array()
        output.write(header)

        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        val buffer = ByteArray(CHUNK_SIZE)
        var index = 0
        while (true) {
            val read = readFully(input, buffer)
            if (read <= 0) break
            cipher.init(
                Cipher.ENCRYPT_MODE,
                SecretKeySpec(key, "AES"),
                GCMParameterSpec(TAG_BITS, nonceFor(baseNonce, index))
            )
            cipher.updateAAD(header)
            cipher.updateAAD(indexBytes(index))
            val ct = cipher.doFinal(buffer, 0, read)
            writeChunk(output, index, ct)
            index++
            if (read < CHUNK_SIZE) break
        }

        cipher.init(
            Cipher.ENCRYPT_MODE,
            SecretKeySpec(key, "AES"),
            GCMParameterSpec(TAG_BITS, nonceFor(baseNonce, index))
        )
        cipher.updateAAD(header)
        cipher.updateAAD(indexBytes(index))
        cipher.updateAAD("FINAL".toByteArray(Charsets.US_ASCII))
        writeChunk(output, index, cipher.doFinal())
        output.flush()
    }

    fun decrypt(input: InputStream, output: OutputStream, key: ByteArray) {
        require(key.size == 32) { "AES-256 benötigt einen 32-Byte-Schlüssel" }
        val header = readExactly(input, HEADER_BYTES)
        if (!header.copyOfRange(0, 6).contentEquals(MAGIC)) {
            throw IllegalArgumentException("Keine VaultLens-.vlenc-Datei (Magic fehlt).")
        }
        if (header[6] != VERSION) throw IllegalArgumentException("Nicht unterstützte .vlenc-Version: ${header[6]}")
        val chunkSize = ByteBuffer.wrap(header, 7, 4).int
        if (chunkSize !in 4096..1024 * 1024) throw IllegalArgumentException("Ungültige Chunk-Größe: $chunkSize")
        val baseNonce = header.copyOfRange(11, HEADER_BYTES)

        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        val indexAad = ByteArray(4)
        val ciphertextBuffer = ByteArray(chunkSize + TAG_BYTES)
        var expectedIndex = 0
        var sawFinal = false

        while (true) {
            val headerChunk = readExactlyOrNull(input, 8) ?: break
            val index = ByteBuffer.wrap(headerChunk, 0, 4).int
            val length = ByteBuffer.wrap(headerChunk, 4, 4).int
            if (index != expectedIndex) throw IllegalStateException("Chunk-Reihenfolge manipuliert: $index statt $expectedIndex")
            if (length < 0 || length > ciphertextBuffer.size) throw IllegalStateException("Ungültige Chunk-Länge: $length")

            val ct = readExactly(input, length)
            cipher.init(
                Cipher.DECRYPT_MODE,
                SecretKeySpec(key, "AES"),
                GCMParameterSpec(TAG_BITS, nonceFor(baseNonce, index))
            )
            cipher.updateAAD(header)
            System.arraycopy(headerChunk, 0, indexAad, 0, 4)
            cipher.updateAAD(indexAad)

            // Der Terminator enthält ausschließlich den 16-Byte-Tag (Längenfeld 16).
            // Ein Datenchunk hat immer mindestens ein Nutzbyte, daher ist das eindeutig.
            if (length == TAG_BYTES) {
                cipher.updateAAD("FINAL".toByteArray(Charsets.US_ASCII))
                cipher.doFinal(ct) // wirft bei Manipulation
                sawFinal = true
                break
            }
            output.write(cipher.doFinal(ct))
            expectedIndex++
        }

        if (!sawFinal) throw IllegalStateException("Container wurde abgeschnitten (Terminator fehlt).")
        output.flush()
    }

    private fun writeChunk(output: OutputStream, index: Int, ciphertext: ByteArray) {
        val header = ByteBuffer.allocate(8).putInt(index).putInt(ciphertext.size).array()
        output.write(header)
        output.write(ciphertext)
    }

    private fun nonceFor(baseNonce: ByteArray, index: Int): ByteArray {
        val nonce = baseNonce.copyOf()
        ByteBuffer.wrap(nonce, 8, 4).putInt(index)
        return nonce
    }

    private fun indexBytes(index: Int): ByteArray = ByteBuffer.allocate(4).putInt(index).array()

    private fun readFully(input: InputStream, buffer: ByteArray): Int {
        var total = 0
        while (total < buffer.size) {
            val read = input.read(buffer, total, buffer.size - total)
            if (read < 0) break
            total += read
        }
        return total
    }

    private fun readExactly(input: InputStream, size: Int): ByteArray {
        val out = ByteArray(size)
        var offset = 0
        while (offset < size) {
            val read = input.read(out, offset, size - offset)
            if (read < 0) throw EOFException("Unerwartetes Dateiende bei $offset/$size")
            offset += read
        }
        return out
    }

    private fun readExactlyOrNull(input: InputStream, size: Int): ByteArray? {
        val first = input.read()
        if (first < 0) return null
        val out = ByteArray(size)
        out[0] = first.toByte()
        var offset = 1
        while (offset < size) {
            val read = input.read(out, offset, size - offset)
            if (read < 0) throw EOFException("Unvollständiger Chunk-Kopf")
            offset += read
        }
        return out
    }
}
