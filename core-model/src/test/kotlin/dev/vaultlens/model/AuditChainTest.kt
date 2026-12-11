package dev.vaultlens.model

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class AuditChainTest {

    private val ts = "2026-12-11T00:00:00Z"

    @Test
    fun `chain appends and verifies`() {
        val chain = AuditChain()
        val first = chain.append("CASE_CREATE", "fall-1|titel", ts)
        val second = chain.append("EVIDENCE_IMPORT", "sha256:abc", ts)

        assertEquals(1L, first.seq)
        assertEquals(AuditChain.GENESIS, first.prevHash)
        assertEquals(first.entryHash, second.prevHash)
        assertTrue(chain.verify().valid)
    }

    @Test
    fun `tampering with details breaks verification`() {
        val chain = AuditChain()
        chain.append("A", "original", ts)
        chain.append("B", "zweiter", ts)
        val entries = chain.snapshot().toMutableList()
        entries[0] = entries[0].copy(details = "manipuliert")

        val verification = AuditChain.verifyChain(entries)
        assertFalse(verification.valid)
        assertEquals(1L, verification.firstBrokenSeq)
    }

    @Test
    fun `removing an entry is detected`() {
        val chain = AuditChain()
        chain.append("A", "1", ts)
        chain.append("B", "2", ts)
        chain.append("C", "3", ts)
        val broken = listOf(chain.snapshot()[0], chain.snapshot()[2])
        val verification = AuditChain.verifyChain(broken)
        assertFalse(verification.valid)
        assertEquals(3L, verification.firstBrokenSeq)
    }

    @Test
    fun `field boundaries cannot be shifted`() {
        val a = AuditChain.computeHash(1, ts, "AB", "C", AuditChain.GENESIS)
        val b = AuditChain.computeHash(1, ts, "A", "BC", AuditChain.GENESIS)
        assertNotEquals(a, b)
    }

    @Test
    fun `jsonl round trip through store`() {
        val dir = createTempDir(prefix = "audit")
        val file = java.io.File(dir, "audit.jsonl")
        val store = AuditLogStore(file)
        store.append("A", "eins", ts)
        store.append("B", "zwei | mit pipe", ts)

        val loaded = store.load()
        println("AUDIT-DEBUG datei-inhalt<<\n" + file.readText() + "\n>>")
        println("AUDIT-DEBUG entries=" + loaded.entries)
        println("AUDIT-DEBUG verification=" + loaded.verification)
        assertEquals("Erwartet 2 Einträge, Datei: " + file.readText(), 2, loaded.entries.size)
        assertTrue(loaded.verification.valid)
        assertEquals("zwei | mit pipe", loaded.entries[1].details)

        // Manipulierte Kopie eines Eintrags anhängen -> Kette muss brechen.
        val lines = file.readLines().toMutableList()
        lines.add(lines[0].replace("eins", "manipuliert"))
        file.writeText(lines.joinToString("\n") + "\n")

        val tampered = store.load()
        assertFalse(tampered.verification.valid)
        assertEquals(1L, tampered.verification.firstBrokenSeq)
    }
}
