package dev.vaultlens.forensics

import java.io.File

data class PdfDeepAnalysis(
    val fileName: String,
    val fileSizeBytes: Long,
    val sha256: String,
    val pdfVersion: String,
    val pageCount: Int,
    val isEncrypted: Boolean,
    val incrementalUpdateCount: Int,
    val hasJavaScript: Boolean,
    val hasOpenActionOrAutoAction: Boolean,
    val hasLaunchAction: Boolean,
    val hasEmbeddedFiles: Boolean,
    val hasAcroForm: Boolean,
    val hasAnnotations: Boolean,
    val hasDigitalSignatures: Boolean,
    val hasXmpMetadata: Boolean,
    val extractedMetadata: Map<String, String>,
    val extractedUris: List<String>,
    val riskFlags: List<String>
)

/**
 * Normalisierte Redaktionsfläche in Seitenkoordinaten [0.0..1.0].
 * Unabhängig von DPI und Renderauflösung.
 */
data class NormalizedRedactionRect(
    val pageIndex: Int,
    val left: Float,
    val top: Float,
    val right: Float,
    val bottom: Float
) {
    init {
        require(pageIndex >= 0) { "pageIndex muss >= 0 sein" }
        require(left in 0f..1f && top in 0f..1f && right in 0f..1f && bottom in 0f..1f) {
            "Koordinaten müssen zwischen 0.0 und 1.0 liegen"
        }
        require(right > left) { "Rechteckbreite muss > 0 sein" }
        require(bottom > top) { "Rechteckhöhe muss > 0 sein" }
    }
}

data class PdfRedactionReport(
    val outputFile: File,
    val outputSha256: String,
    val pagesProcessed: Int,
    val stripsRendered: Int,
    val regionsRedacted: Int,
    val optimizedForMemory: Boolean,
    val metadataStripped: Boolean,
    val verifiedCleanTerms: List<String>
)
