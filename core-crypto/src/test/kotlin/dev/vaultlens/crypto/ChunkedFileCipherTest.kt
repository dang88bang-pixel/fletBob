package dev.vaultlens.crypto

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.security.SecureRandom

class ChunkedFileCipherTest {

    private val key = ByteArray(32) { (it * 7).toByte() }

    private fun encrypt(plain: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        ChunkedFileCipher.encrypt(ByteArrayInputStream(plain), out, key)
        return out.toByteArray()
    }

    private fun decrypt(cipherText: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        ChunkedFileCipher.decrypt(ByteArrayInputStream(cipherText), out, key)
        return out.toByteArray()
    }

    @Test
    fun `round trip across chunk boundaries`() {
        for (size in intArrayOf(0, 1, 4095, 4096, 65_535, 65_536, 65_537, 200_000)) {
            val plain = ByteArray(size).also { SecureRandom().nextBytes(it) }
            val cipherText = encrypt(plain)
            assertArrayEquals("Größe $size", plain, decrypt(cipherText))
        }
    }

    @Test
    fun `tampered ciphertext is rejected`() {
        val plain = ByteArray(10_000) { it.toByte() }
        val cipherText = encrypt(plain)
        cipherText[cipherText.size / 2] = (cipherText[cipherText.size / 2] + 1).toByte()
        assertThrows(Exception::class.java) { decrypt(cipherText) }
    }

    @Test
    fun `truncated container is rejected instead of silently shortened`() {
        val plain = ByteArray(150_000) { (it % 251).toByte() }
        val cipherText = encrypt(plain)
        val truncated = cipherText.copyOfRange(0, cipherText.size - 40)
        assertThrows(Exception::class.java) { decrypt(truncated) }
    }

    @Test
    fun `wrong key fails`() {
        val cipherText = encrypt("VaultLens".toByteArray())
        val out = ByteArrayOutputStream()
        assertThrows(Exception::class.java) {
            ChunkedFileCipher.decrypt(ByteArrayInputStream(cipherText), out, ByteArray(32) { 1 })
        }
    }

    @Test
    fun `header magic is present`() {
        val cipherText = encrypt("x".toByteArray())
        assertTrue(String(cipherText, 0, 6, Charsets.US_ASCII) == "VLENC1")
    }
}
