package dev.vaultlens.ai

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PiiDetectorTest {

    @Test
    fun `valid iban is detected with checksum`() {
        assertEquals(1, PiiDetector.ibanMod97("DE89370400440532013000"))
        assertFalse(PiiDetector.ibanMod97("DE00370400440532013000") == 1)

        val matches = PiiDetector.detect("Konto: DE89 3704 0044 0532 0130 00 Ende")
        assertTrue(matches.any { it.kind == PiiKind.IBAN })
        val iban = matches.first { it.kind == PiiKind.IBAN }
        assertFalse(iban.masked.contains("3704"))
    }

    @Test
    fun `luhn accepts known test card and rejects broken number`() {
        assertTrue(PiiDetector.luhn("4111111111111111"))
        assertFalse(PiiDetector.luhn("4111111111111121"))

        val matches = PiiDetector.detect("Karte 4111 1111 1111 1111")
        assertTrue(matches.any { it.kind == PiiKind.CREDIT_CARD })
    }

    @Test
    fun `german tax id iso7064 validation`() {
        assertTrue(PiiDetector.deTaxIdValid("86095742719"))
        assertFalse(PiiDetector.deTaxIdValid("86095742710"))
        assertTrue(PiiDetector.detect("Steuer-ID: 86 095 742 719").any { it.kind == PiiKind.DE_TAX_ID })
    }

    @Test
    fun `email and ipv4 are detected without checksum`() {
        val matches = PiiDetector.detect("Mail an a.b@example.org von 192.168.10.4")
        assertTrue(matches.any { it.kind == PiiKind.EMAIL })
        assertTrue(matches.any { it.kind == PiiKind.IPV4 })
    }

    @Test
    fun `overlapping matches prefer longer span`() {
        val matches = PiiDetector.detect("IBAN DE89370400440532013000")
        assertEquals(matches.sortedBy { it.start }, matches)
        val overlapping = matches.filter { a -> matches.any { b -> a !== b && a.start < b.end && a.end > b.start } }
        assertTrue(overlapping.isEmpty())
    }

    @Test
    fun `mask keeps only outer characters`() {
        assertEquals("••••••", PiiDetector.mask("123456"))
        val maskedIban = PiiDetector.mask("DE89370400440532013000")
        assertTrue(maskedIban.startsWith("DE"))
        assertTrue(maskedIban.endsWith("00"))
        assertTrue(maskedIban.contains("•"))
    }
}
