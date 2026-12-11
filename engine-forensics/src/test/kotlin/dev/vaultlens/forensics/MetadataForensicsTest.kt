package dev.vaultlens.forensics

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream

class MetadataForensicsTest {

    /** Minimales JPEG mit einer DQT-Tabelle und optional angehängten Bytes. */
    private fun jpegWithDqt(trailingBytes: Int = 0): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(byteArrayOf(0xFF.toByte(), 0xD8.toByte()))                 // SOI
        out.write(byteArrayOf(0xFF.toByte(), 0xDB.toByte(), 0x00, 0x43))     // DQT, Länge 67
        out.write(0x00)                                                       // Precision 0, ID 0
        for (value in 1..64) out.write(value)
        out.write(byteArrayOf(0xFF.toByte(), 0xD9.toByte()))                 // EOI
        repeat(trailingBytes) { out.write(0x41) }
        return out.toByteArray()
    }

    @Test
    fun `parses quantization table`() {
        val forensics = MetadataForensics()
        val tables = forensics.parseDqtTables(jpegWithDqt())
        assertEquals(1, tables.size)
        assertEquals(0, tables[0].id)
        assertEquals(0, tables[0].precisionBits)
        assertEquals(1, tables[0].values.first())
        assertEquals(64, tables[0].values.last())
    }

    @Test
    fun `detects trailing data after eoi`() {
        val forensics = MetadataForensics()
        assertEquals(0, forensics.trailingAfterEoi(jpegWithDqt()))
        assertEquals(16, forensics.trailingAfterEoi(jpegWithDqt(16)))
    }

    @Test
    fun `identical dqt tables compare equal`() {
        val forensics = MetadataForensics()
        val first = java.io.File.createTempFile("first", ".jpg").apply { writeBytes(jpegWithDqt()) }
        val second = java.io.File.createTempFile("second", ".jpg").apply { writeBytes(jpegWithDqt()) }
        val comparison = forensics.compareDqt(first, second)
        assertTrue(comparison.identicalTables)
        assertFalse(comparison.detail.isBlank())
        first.delete()
        second.delete()
    }
}
