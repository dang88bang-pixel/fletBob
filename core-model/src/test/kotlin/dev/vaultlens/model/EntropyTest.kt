package dev.vaultlens.model

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class EntropyTest {

    @Test
    fun `constant buffer has zero entropy`() {
        val data = ByteArray(4096) { 0x41 }
        assertEquals(0.0, Entropy.of(data), 0.0001)
    }

    @Test
    fun `all byte values uniformly distributed reach eight bits`() {
        val data = ByteArray(256 * 64) { (it % 256).toByte() }
        assertEquals(8.0, Entropy.of(data), 0.01)
    }

    @Test
    fun `text has low entropy and is classified`() {
        val text = "Der schnelle braune Fuchs springt über den faulen Hund. ".repeat(100)
        val entropy = Entropy.of(text.toByteArray())
        assertTrue(entropy in 3.0..6.0)
        assertTrue(Entropy.classify(entropy).isNotEmpty())
    }

    @Test
    fun `sha256 matches known vector`() {
        assertEquals(
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            Sha256.hex("abc")
        )
    }
}
