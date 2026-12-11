package dev.vaultlens

import dev.vaultlens.usb.NokiaNbuParser
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class NokiaNbuParserTest {

    @Test
    fun `extracts vcards vmsgs and calendar entries`() {
        val builder = StringBuilder()
        builder.append("BEGIN:VCARD\r\nVERSION:2.1\r\nFN:Anna Beispiel\r\nTEL:+4930123456\r\nEND:VCARD\r\n")
        builder.append("BEGIN:VMSG\r\nSUBJECT:Nachricht 1\r\nBODY:Hallo\r\nEND:VMSG\r\n")
        builder.append("BEGIN:VCALENDAR\r\nSUMMARY:Termin\r\nEND:VCALENDAR\r\n")

        val file = File.createTempFile("nokia", ".nbu")
        file.writeBytes(byteArrayOf(0xCC.toByte(), 0x52, 0x33, 0xFC.toByte()) + builder.toString().toByteArray(Charsets.ISO_8859_1))

        val result = NokiaNbuParser.inspect(file)
        assertTrue(result.isValidNbuHeader)
        assertEquals(1, result.vcards.size)
        assertEquals("Anna Beispiel", result.vcards.first().preview)
        assertEquals(1, result.smsMessages.size)
        assertEquals(1, result.calendarItems.size)
        assertEquals(file.length(), result.fileSizeBytes)
        file.delete()
    }

    @Test
    fun `missing magic is reported instead of silently accepted`() {
        val file = File.createTempFile("plain", ".nbu")
        file.writeText("BEGIN:VCARD\nFN:Test\nEND:VCARD\n")
        val result = NokiaNbuParser.inspect(file)
        assertFalse(result.isValidNbuHeader)
        assertEquals(1, result.vcards.size)
        assertTrue(result.notes.any { it.contains("Signatur") })
        file.delete()
    }
}
