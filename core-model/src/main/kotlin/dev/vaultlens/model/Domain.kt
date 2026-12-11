package dev.vaultlens.model

import java.time.Instant

/** Betriebsprofil eines Falls. Bestimmt, welche Aktionen ohne Zusatzfreigabe erlaubt sind. */
enum class PolicyProfile {
    /** Strenger Forensik-Modus: jede Schreiboperation benötigt ein biometrisches Permit. */
    FORENSIC_STRICT,

    /** Standard-Datenschutzmodus: Schreiben nur in den App-Tresor, nie auf Beweismittel. */
    PRIVACY_STANDARD,

    /** Netzwerk vollständig gesperrt (kein TSA, kein Electrum, kein Gate-Hub). */
    AIRGAP_OFFLINE;

    /** Beweismittel selbst dürfen in keinem Profil verändert werden. */
    val allowsEvidenceMutation: Boolean get() = false
}

enum class SourceKind {
    SAF, USB_MSC, MTP, NOKIA_E72, ADB, SHIZUKU, IMAGE_CONTAINER, DELETED_CARVED
}

enum class FindingEngine {
    PDF, ARCHIVE, SQLITE, OFFICE, METADATA, APKSIG, OCR, AUDIO, PII, IMAGING, USB, ADB, SHIZUKU
}

enum class Severity { INFO, LOW, MEDIUM, HIGH, CRITICAL }

data class CaseRecord(
    val caseId: String,
    val title: String,
    val policyProfile: PolicyProfile,
    val createdUtc: String,
    val updatedUtc: String,
    val notes: String? = null
) {
    init {
        require(caseId.isNotBlank()) { "caseId darf nicht leer sein" }
        require(title.isNotBlank()) { "Titel darf nicht leer sein" }
    }

    companion object {
        fun create(title: String, policyProfile: PolicyProfile): CaseRecord {
            val now = Instant.now().toString()
            return CaseRecord(
                caseId = java.util.UUID.randomUUID().toString(),
                title = title,
                policyProfile = policyProfile,
                createdUtc = now,
                updatedUtc = now
            )
        }
    }
}

data class EvidenceItem(
    val itemId: String,
    val caseId: String,
    val sourceKind: SourceKind,
    val originalName: String,
    val sizeBytes: Long,
    val sha256Hex: String,
    val detectedMime: String,
    val extensionMismatch: Boolean,
    val polyglotFlag: Boolean,
    val shannonEntropy: Double,
    val vaultRelPath: String?,
    val acquiredUtc: String
) {
    init {
        require(sizeBytes >= 0) { "sizeBytes darf nicht negativ sein" }
        require(sha256Hex.length == 64) { "SHA-256 muss 64 Hex-Zeichen haben" }
    }
}

data class Finding(
    val findingId: String,
    val itemId: String,
    val engine: FindingEngine,
    val severity: Severity,
    val summary: String,
    val maskedPreview: String? = null,
    val sensitive: Boolean = false,
    val createdAtUtc: String = Instant.now().toString()
)

data class RedactionJob(
    val jobId: String,
    val sourceItemId: String,
    val outputName: String,
    val outputSha256: String,
    val dpi: Int,
    val regionsJson: String,
    val negativeCheckPassed: Boolean,
    val createdAtUtc: String
)

data class ProvenanceProof(
    val proofId: String,
    val caseId: String,
    val targetSha256: String,
    val ed25519SignatureBase64: String,
    val caseUcoJson: String,
    val createdAtUtc: String
)
