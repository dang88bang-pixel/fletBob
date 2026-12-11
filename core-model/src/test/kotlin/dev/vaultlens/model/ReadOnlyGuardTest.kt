package dev.vaultlens.model

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class ReadOnlyGuardTest {

    @Test
    fun `write without permit is rejected`() {
        val guard = ReadOnlyGuard { 0L }
        val error = assertThrows(ReadOnlyViolationException::class.java) {
            guard.write("EXPORT", "fall/manifest.json", null) { "geschrieben" }
        }
        assertTrue(error.message!!.contains("ohne biometrische Freigabe"))
        assertTrue(guard.auditTrail().any { it.startsWith("DENY") })
    }

    @Test
    fun `permit is single use and bound to target`() {
        var now = 1_000L
        val guard = ReadOnlyGuard { now }
        val permit = WritePermit("EXPORT", "fall/manifest.json", issuedAtMillis = now)

        assertEquals("ok", guard.write("EXPORT", "fall/manifest.json", permit) { "ok" })

        assertThrows(ReadOnlyViolationException::class.java) {
            guard.write("EXPORT", "fall/manifest.json", permit) { "nochmal" }
        }
        val other = WritePermit("EXPORT", "anderes/ziel", issuedAtMillis = now)
        assertThrows(ReadOnlyViolationException::class.java) {
            guard.write("EXPORT", "fall/manifest.json", other) { "falsches Ziel" }
        }
    }

    @Test
    fun `expired permit is rejected`() {
        var now = 1_000L
        val guard = ReadOnlyGuard { now }
        val permit = WritePermit("EXPORT", "ziel", issuedAtMillis = now, validForMillis = 5_000L)
        now += 6_000L
        assertThrows(ReadOnlyViolationException::class.java) {
            guard.write("EXPORT", "ziel", permit) { Unit }
        }
    }

    @Test
    fun `evidence mutation is always denied`() {
        val guard = ReadOnlyGuard { 0L }
        assertThrows(ReadOnlyViolationException::class.java) {
            guard.denyEvidenceMutation("WRITE", "/mnt/usb/beweis.jpg")
        }
        assertFalse(guard.auditTrail().isEmpty())
    }
}
