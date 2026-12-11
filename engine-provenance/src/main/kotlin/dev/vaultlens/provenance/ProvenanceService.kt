package dev.vaultlens.provenance

import dev.vaultlens.model.AuditChain
import dev.vaultlens.model.AuditEntry
import dev.vaultlens.model.CaseRecord
import dev.vaultlens.model.EvidenceItem
import dev.vaultlens.model.Finding
import dev.vaultlens.model.Json
import dev.vaultlens.model.Sha256
import java.io.File

/**
 * Erzeugt signierte Fall-Manifeste.
 *
 * Die Signatur deckt den SHA-256 des Manifests ab; das Manifest enthält
 * seinerseits alle Beweismittel-Hashes und den Kopf der Audit-Kette. Damit sind
 * Datei, Manifest und Protokoll kryptografisch verknüpft.
 */
class ProvenanceService(private val signer: Ed25519Signer) {

    data class SignedManifest(
        val manifestJson: String,
        val manifestSha256: String,
        val signatureBase64: String,
        val publicKeyBase64: String,
        val verificationCode: String
    )

    fun signCase(
        case: CaseRecord,
        evidence: List<EvidenceItem>,
        findings: List<Finding>,
        audit: List<AuditEntry>,
        auditVerificationValid: Boolean
    ): SignedManifest {
        require(auditVerificationValid) {
            "Audit-Kette ist nicht integer – es wird kein Manifest signiert."
        }
        val tail = audit.lastOrNull()?.entryHash ?: AuditChain.GENESIS
        val manifest = CaseExport.manifest(case, evidence, findings, tail, signer.publicKeyBase64())
        val manifestHash = Sha256.hex(manifest)
        val signature = signer.sign(manifest.toByteArray(Charsets.UTF_8))
        check(signer.verify(manifest.toByteArray(Charsets.UTF_8), signature)) {
            "Selbstprüfung der Ed25519-Signatur fehlgeschlagen."
        }
        return SignedManifest(
            manifestJson = manifest,
            manifestSha256 = manifestHash,
            signatureBase64 = signature,
            publicKeyBase64 = signer.publicKeyBase64(),
            verificationCode = manifestHash.take(16)
        )
    }

    /** Schreibt Manifest + `.sig` + `.pub` in ein Ausgabeverzeichnis. */
    fun export(
        outputDir: File,
        case: CaseRecord,
        evidence: List<EvidenceItem>,
        findings: List<Finding>,
        audit: List<AuditEntry>,
        auditVerificationValid: Boolean
    ): SignedManifest {
        val signed = signCase(case, evidence, findings, audit, auditVerificationValid)
        outputDir.mkdirs()
        File(outputDir, "${case.caseId}.manifest.json").writeText(signed.manifestJson)
        File(outputDir, "${case.caseId}.manifest.sig").writeText(signed.signatureBase64)
        File(outputDir, "${case.caseId}.manifest.pub").writeText(signed.publicKeyBase64)
        File(outputDir, "${case.caseId}.audit.jsonl").writeText(CaseExport.auditJsonLines(audit))
        File(outputDir, "${case.caseId}.uco.json").writeText(
            CaseExport.caseUcoJson(case, evidence, findings, signed.manifestSha256, signed.publicKeyBase64)
        )
        File(outputDir, "${case.caseId}.stix.json").writeText(CaseExport.stixBundle(case, evidence))
        File(outputDir, "${case.caseId}.sha256").writeText(
            Json.build {
                str("manifest", signed.manifestSha256)
                evidence.forEach { item -> str(item.originalName, item.sha256Hex) }
            }
        )
        return signed
    }
}
