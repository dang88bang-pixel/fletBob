package dev.vaultlens.provenance

import dev.vaultlens.model.AuditChain
import dev.vaultlens.model.CaseRecord
import dev.vaultlens.model.EvidenceItem
import dev.vaultlens.model.Finding
import dev.vaultlens.model.FindingEngine
import dev.vaultlens.model.PolicyProfile
import dev.vaultlens.model.Severity
import dev.vaultlens.model.SourceKind
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.time.Instant

class ProvenanceTest {

    private fun sampleEvidence(caseId: String) = EvidenceItem(
        itemId = "item-1",
        caseId = caseId,
        sourceKind = SourceKind.SAF,
        originalName = "beweis.pdf",
        sizeBytes = 1024,
        sha256Hex = "a".repeat(64),
        detectedMime = "application/pdf",
        extensionMismatch = false,
        polyglotFlag = false,
        shannonEntropy = 7.4,
        vaultRelPath = "evidence/beweis.pdf",
        acquiredUtc = Instant.now().toString()
    )

    @Test
    fun `ed25519 sign and verify`() {
        val signer = Ed25519Signer.generate()
        val message = "Manifest-Inhalt".toByteArray()
        val signature = signer.sign(message)

        assertTrue(Ed25519Signer.verify(signer.publicKeyBase64(), message, signature))
        assertFalse(Ed25519Signer.verify(signer.publicKeyBase64(), "anderer Inhalt".toByteArray(), signature))
    }

    @Test
    fun `signature is deterministic for same seed`() {
        val seed = ByteArray(32) { it.toByte() }
        val first = Ed25519Signer(seed).sign("x")
        val second = Ed25519Signer(seed).sign("x")
        assertEquals(first, second)
    }

    @Test
    fun `manifest export writes signed artifacts`() {
        val case = CaseRecord.create("Testfall", PolicyProfile.FORENSIC_STRICT)
        val evidence = listOf(sampleEvidence(case.caseId))
        val findings = listOf(
            Finding("f1", "item-1", FindingEngine.PDF, Severity.HIGH, "JavaScript enthalten")
        )
        val chain = AuditChain()
        chain.append("CASE_CREATE", case.caseId)
        chain.append("EVIDENCE_IMPORT", "item-1")

        val signer = Ed25519Signer.generate()
        val dir = createTempDir(prefix = "export")
        val signed = ProvenanceService(signer).export(
            outputDir = dir,
            case = case,
            evidence = evidence,
            findings = findings,
            audit = chain.snapshot(),
            auditVerificationValid = chain.verify().valid
        )

        assertTrue(File(dir, "${case.caseId}.manifest.json").isFile)
        assertTrue(File(dir, "${case.caseId}.manifest.sig").isFile)
        assertTrue(File(dir, "${case.caseId}.uco.json").isFile)
        assertTrue(File(dir, "${case.caseId}.stix.json").isFile)

        val manifestBytes = File(dir, "${case.caseId}.manifest.json").readBytes()
        assertTrue(Ed25519Signer.verify(signed.publicKeyBase64, manifestBytes, signed.signatureBase64))
        assertEquals(64, signed.manifestSha256.length)

        val uco = File(dir, "${case.caseId}.uco.json").readText()
        assertTrue(uco.contains("uco-core:Bundle"))
        assertTrue(uco.contains("a".repeat(64)))

        val stix = File(dir, "${case.caseId}.stix.json").readText()
        assertTrue(stix.contains("\"spec_version\":\"2.1\""))
        assertTrue(stix.contains("SHA-256"))
        dir.deleteRecursively()
    }

    @Test
    fun `broken audit chain blocks signing`() {
        val case = CaseRecord.create("Testfall", PolicyProfile.AIRGAP_OFFLINE)
        val signer = Ed25519Signer.generate()
        val error = runCatching {
            ProvenanceService(signer).signCase(case, emptyList(), emptyList(), emptyList(), false)
        }.exceptionOrNull()
        assertTrue(error is IllegalArgumentException)
    }
}
