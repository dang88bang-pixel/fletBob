package dev.vaultlens.forensics

import android.graphics.pdf.PdfRenderer
import android.os.ParcelFileDescriptor
import dev.vaultlens.model.Sha256
import java.io.File
import java.io.RandomAccessFile

/**
 * Forensische PDF-Tiefenanalyse (strikt lesend).
 *
 * Die Strukturprüfung arbeitet auf den Rohbytes; die Seitenzahl kommt aus dem
 * Android-PdfRenderer. Bei verschlüsselten PDFs wird bewusst keine Seitenzahl
 * geschätzt, sondern `-1` gemeldet.
 */
class PdfAnalyzer {

    companion object {
        private const val MAX_SCAN_BYTES = 96 * 1024 * 1024
    }

    fun analyze(pdfFile: File): PdfDeepAnalysis {
        require(pdfFile.isFile) { "PDF existiert nicht: ${pdfFile.absolutePath}" }
        val length = pdfFile.length()
        val scanLength = minOf(length, MAX_SCAN_BYTES.toLong()).toInt()
        val bytes = ByteArray(scanLength)
        RandomAccessFile(pdfFile, "r").use { raf ->
            var offset = 0
            while (offset < scanLength) {
                val read = raf.read(bytes, offset, scanLength - offset)
                if (read <= 0) break
                offset += read
            }
        }
        val raw = String(bytes, Charsets.ISO_8859_1)
        val truncatedScan = length > scanLength

        val version = Regex("%PDF-(\\d+\\.\\d+)").find(raw.take(1024))?.groupValues?.get(1) ?: "unbekannt"
        val isEncrypted = raw.contains("/Encrypt")
        val eofCount = Regex("%%EOF").findAll(raw).count()
        val incrementalUpdates = (eofCount - 1).coerceAtLeast(0)

        val hasJavaScript = raw.contains("/JavaScript") || Regex("/JS[\\s(\\[<]").containsMatchIn(raw)
        val hasOpenAction = raw.contains("/OpenAction") || Regex("/AA[\\s/\\[]").containsMatchIn(raw)
        val hasLaunch = raw.contains("/Launch")
        val hasEmbedded = raw.contains("/EmbeddedFiles") || raw.contains("/Filespec")
        val hasAcroForm = raw.contains("/AcroForm")
        val hasAnnotations = raw.contains("/Annots")
        val hasSignatures = raw.contains("/ByteRange") && Regex("/Type\\s*/Sig").containsMatchIn(raw)
        val hasXmp = raw.contains("<x:xmpmeta") || raw.contains("/Metadata")

        val metadata = extractInfoMetadata(raw)
        val uris = Regex("/URI\\s*\\(([^)]{1,512})\\)")
            .findAll(raw)
            .map { it.groupValues[1] }
            .distinct()
            .take(200)
            .toList()

        val pageCount = if (isEncrypted) -1 else countPages(pdfFile)

        val flags = buildList {
            if (hasJavaScript) add("KRITISCH: /JavaScript bzw. /JS vorhanden")
            if (hasLaunch) add("KRITISCH: /Launch-Aktion vorhanden")
            if (hasOpenAction) add("WARNUNG: /OpenAction oder /AA (automatische Aktion)")
            if (hasEmbedded) add("HINWEIS: Eingebettete Dateien (/EmbeddedFiles)")
            if (incrementalUpdates > 0) {
                add("FORENSIK: $incrementalUpdates Incremental Update(s) – ältere Revisionen können erhalten sein")
            }
            if (hasXmp || metadata.isNotEmpty()) {
                add("DATENSCHUTZ: Metadaten/XMP vorhanden (${metadata.keys.joinToString()})")
            }
            if (isEncrypted) add("INFO: PDF ist verschlüsselt (/Encrypt)")
            if (truncatedScan) add("HINWEIS: Nur $scanLength von $length Byte strukturell gescannt")
        }

        return PdfDeepAnalysis(
            fileName = pdfFile.name,
            fileSizeBytes = length,
            sha256 = Sha256.ofFile(pdfFile),
            pdfVersion = version,
            pageCount = pageCount,
            isEncrypted = isEncrypted,
            incrementalUpdateCount = incrementalUpdates,
            hasJavaScript = hasJavaScript,
            hasOpenActionOrAutoAction = hasOpenAction,
            hasLaunchAction = hasLaunch,
            hasEmbeddedFiles = hasEmbedded,
            hasAcroForm = hasAcroForm,
            hasAnnotations = hasAnnotations,
            hasDigitalSignatures = hasSignatures,
            hasXmpMetadata = hasXmp,
            extractedMetadata = metadata,
            extractedUris = uris,
            riskFlags = flags
        )
    }

    private fun countPages(pdfFile: File): Int = runCatching {
        ParcelFileDescriptor.open(pdfFile, ParcelFileDescriptor.MODE_READ_ONLY).use { pfd ->
            PdfRenderer(pfd).use { it.pageCount }
        }
    }.getOrDefault(-1)

    private fun extractInfoMetadata(raw: String): Map<String, String> {
        val keys = listOf("Title", "Author", "Subject", "Keywords", "Creator", "Producer", "CreationDate", "ModDate")
        val out = LinkedHashMap<String, String>()
        for (key in keys) {
            val match = Regex("/$key\\s*\\(([^)]{1,512})\\)").find(raw)
            if (match != null) out[key] = match.groupValues[1]
        }
        return out
    }
}
