package dev.vaultlens.forensics

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class BinarySignaturesTest {

    @Test
    fun `detects pdf and extension mismatch`() {
        val file = File.createTempFile("triage", ".jpg")
        file.writeText("%PDF-1.7\n1 0 obj <<>> endobj\n%%EOF")
        val triage = BinarySignatures.triage(file)
        assertEquals("application/pdf", triage.detectedMime)
        assertTrue(triage.extensionMismatch)
        assertTrue(triage.sha256.length == 64)
        file.delete()
    }

    @Test
    fun `detects multiple signatures as polyglot hint`() {
        val file = File.createTempFile("poly", ".bin")
        file.writeBytes(
            "%PDF-1.7\n".toByteArray() +
                ByteArray(64) +
                byteArrayOf(0x50, 0x4B, 0x03, 0x04) +
                ByteArray(16)
        )
        val triage = BinarySignatures.triage(file)
        assertTrue(triage.polyglotSignatures.size >= 2)
        assertTrue(triage.notes.any { it.contains("Polyglot") })
        file.delete()
    }

    @Test
    fun `sqlite header is recognised`() {
        val file = File.createTempFile("sqlite", ".sqlite")
        file.writeBytes("SQLite format 3\u0000".toByteArray(Charsets.US_ASCII) + ByteArray(100))
        val triage = BinarySignatures.triage(file)
        assertEquals("application/vnd.sqlite3", triage.detectedMime)
        assertFalse(triage.extensionMismatch)
        file.delete()
    }
}
