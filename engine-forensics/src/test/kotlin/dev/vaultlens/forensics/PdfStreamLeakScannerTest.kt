package dev.vaultlens.forensics

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.File
import java.util.zip.Deflater

class PdfStreamLeakScannerTest {

    private fun deflate(text: String): ByteArray {
        val deflater = Deflater()
        deflater.setInput(text.toByteArray(Charsets.ISO_8859_1))
        deflater.finish()
        val out = ByteArrayOutputStream()
        val buffer = ByteArray(4096)
        while (!deflater.finished()) {
            val count = deflater.deflate(buffer)
            out.write(buffer, 0, count)
        }
        deflater.end()
        return out.toByteArray()
    }

    private fun fakePdf(secret: String): File {
        val file = File.createTempFile("vaultlens", ".pdf")
        file.outputStream().use { output ->
            output.write("%PDF-1.7\n1 0 obj\n<< /Length 100 /Filter /FlateDecode >>\nstream\n".toByteArray())
            output.write(deflate("Vertraulich: $secret Ende"))
            output.write("\nendstream\nendobj\ntrailer\n%%EOF\n".toByteArray())
        }
        return file
    }

    @Test
    fun `finds term inside flate stream`() {
        val file = fakePdf("Max Mustermann")
        val leaked = PdfStreamLeakScanner.findLeakedTerms(file, listOf("Max Mustermann", "nicht vorhanden"))
        assertEquals(listOf("Max Mustermann"), leaked)
        file.delete()
    }

    @Test
    fun `finds term in raw bytes`() {
        val file = File.createTempFile("raw", ".pdf")
        file.writeText("%PDF-1.4\n(Geheimnis: Projekt Nordlicht)\n%%EOF")
        val leaked = PdfStreamLeakScanner.findLeakedTerms(file, listOf("Projekt Nordlicht"))
        assertEquals(listOf("Projekt Nordlicht"), leaked)
        file.delete()
    }

    @Test
    fun `clean file yields no findings`() {
        val file = File.createTempFile("clean", ".pdf")
        file.writeText("%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\n%%EOF")
        assertTrue(PdfStreamLeakScanner.findLeakedTerms(file, listOf("Max Mustermann")).isEmpty())
        file.delete()
    }

    @Test
    fun `stream extraction ignores non stream data`() {
        val bytes = "abc stream\nDATA\nendstream xyz".toByteArray()
        val streams = PdfStreamLeakScanner.extractStreams(bytes)
        assertEquals(1, streams.size)
        assertEquals("DATA\n", String(streams[0]))
    }
}
