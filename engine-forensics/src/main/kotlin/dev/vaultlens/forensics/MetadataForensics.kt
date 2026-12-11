package dev.vaultlens.forensics

import com.drew.imaging.ImageMetadataReader
import dev.vaultlens.model.Sha256
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder

data class JpegQuantTable(
    val id: Int,
    val precisionBits: Int,
    val values: IntArray
) {
    fun stableHash(): String =
        Sha256.hex(values.joinToString(","))
}

data class MediaMetadataReport(
    val fileName: String,
    val sizeBytes: Long,
    val sha256: String,
    val mimeHint: String,
    val metadata: Map<String, String>,
    val hasGps: Boolean,
    val hasXmp: Boolean,
    val hasIptc: Boolean,
    val jpegQuantTables: List<JpegQuantTable>,
    val trailingBytesAfterEoi: Int,
    val notes: List<String>
)

data class DqtComparison(
    val first: String,
    val second: String,
    val identicalTables: Boolean,
    val detail: String
)

/**
 * Medien-Metadaten- und JPEG-Strukturanalyse.
 *
 * Metadaten über metadata-extractor 2.19.0 (EXIF/XMP/IPTC/ICC). Zusätzlich
 * werden JPEG-DQT-Quantisierungstabellen und angehängte Daten nach dem
 * EOI-Marker ausgewertet – beides typische Triage-Hinweise für
 * Doppelkompression bzw. angehängte Nutzlast.
 */
class MetadataForensics {

    fun analyze(file: File): MediaMetadataReport {
        require(file.isFile) { "Datei fehlt: ${file.absolutePath}" }
        // Strukturanalyse nur auf den ersten 64 MiB – Medien-Metadaten liegen im Kopf.
        val limit = minOf(file.length(), 64L * 1024L * 1024L).toInt()
        val bytes = ByteArray(limit)
        file.inputStream().use { input ->
            var offset = 0
            while (offset < limit) {
                val read = input.read(bytes, offset, limit - offset)
                if (read <= 0) break
                offset += read
            }
        }
        val notes = mutableListOf<String>()

        val metadata = LinkedHashMap<String, String>()
        var hasGps = false
        var hasXmp = false
        var hasIptc = false
        var mimeHint = "unbekannt"

        runCatching {
            val extracted = ImageMetadataReader.readMetadata(file)
            for (directory in extracted.directories) {
                val directoryName = directory.name
                if (directoryName.contains("GPS", true)) hasGps = true
                if (directoryName.contains("XMP", true)) hasXmp = true
                if (directoryName.contains("IPTC", true)) hasIptc = true
                for (tag in directory.tags) {
                    metadata["$directoryName/${tag.tagName}"] = tag.description ?: ""
                    if (tag.tagName.equals("Detected File Type Name", true)) {
                        mimeHint = tag.description ?: mimeHint
                    }
                }
            }
        }.onFailure { notes.add("metadata-extractor: ${it.message ?: it.javaClass.simpleName}") }

        val isJpeg = bytes.size > 3 && bytes[0] == 0xFF.toByte() && bytes[1] == 0xD8.toByte()
        val quantTables = if (isJpeg) parseDqtTables(bytes) else emptyList()
        val trailing = if (isJpeg) trailingAfterEoi(bytes) else 0

        if (hasGps) notes.add("GPS-Metadaten vorhanden (Standortdaten).")
        if (quantTables.isNotEmpty()) {
            notes.add("${quantTables.size} JPEG-Quantisierungstabelle(n) gelesen.")
        }
        if (trailing > 0) {
            notes.add("$trailing Byte nach dem JPEG-EOI-Marker (angehängte Daten möglich).")
        }

        return MediaMetadataReport(
            fileName = file.name,
            sizeBytes = file.length(),
            sha256 = Sha256.ofFile(file),
            mimeHint = mimeHint,
            metadata = metadata,
            hasGps = hasGps,
            hasXmp = hasXmp,
            hasIptc = hasIptc,
            jpegQuantTables = quantTables,
            trailingBytesAfterEoi = trailing,
            notes = notes
        )
    }

    fun compareDqt(first: File, second: File): DqtComparison {
        val a = parseDqtTables(first.readBytes())
        val b = parseDqtTables(second.readBytes())
        val signatureA = a.map { "${it.id}:${it.precisionBits}:${it.stableHash()}" }
        val signatureB = b.map { "${it.id}:${it.precisionBits}:${it.stableHash()}" }
        return DqtComparison(
            first = first.name,
            second = second.name,
            identicalTables = signatureA == signatureB,
            detail = if (a.isEmpty() || b.isEmpty()) {
                "Mindestens eine Datei enthält keine lesbaren DQT-Tabellen."
            } else if (signatureA == signatureB) {
                "Identische Quantisierungstabellen (gleiche Encoder-Einstellung oder Re-Encoding)."
            } else {
                "Unterschiedliche Quantisierungstabellen (${a.size} vs. ${b.size} Tabellen)."
            }
        )
    }

    fun parseDqtTables(jpeg: ByteArray): List<JpegQuantTable> {
        if (jpeg.size < 4 || jpeg[0] != 0xFF.toByte() || jpeg[1] != 0xD8.toByte()) return emptyList()
        val tables = mutableListOf<JpegQuantTable>()
        var offset = 2
        while (offset + 3 < jpeg.size) {
            if (jpeg[offset] != 0xFF.toByte()) {
                offset++
                continue
            }
            val marker = jpeg[offset + 1].toInt() and 0xFF
            if (marker == 0xD8 || marker == 0x01 || marker in 0xD0..0xD7) {
                offset += 2
                continue
            }
            if (marker == 0xDA) break // Start of Scan: danach kommen keine DQT mehr
            if (marker == 0xD9) break
            if (offset + 4 > jpeg.size) break
            val length = ((jpeg[offset + 2].toInt() and 0xFF) shl 8) or (jpeg[offset + 3].toInt() and 0xFF)
            if (length < 2 || offset + 2 + length > jpeg.size) break
            if (marker == 0xDB) {
                var cursor = offset + 4
                val segmentEnd = offset + 2 + length
                while (cursor < segmentEnd) {
                    val info = jpeg[cursor].toInt() and 0xFF
                    val precision = info shr 4
                    val id = info and 0x0F
                    val entries = 64
                    val bytesPerEntry = if (precision == 0) 1 else 2
                    val needed = 1 + entries * bytesPerEntry
                    if (cursor + needed > segmentEnd) break
                    val values = IntArray(entries)
                    for (index in 0 until entries) {
                        values[index] = if (bytesPerEntry == 1) {
                            jpeg[cursor + 1 + index].toInt() and 0xFF
                        } else {
                            val hi = jpeg[cursor + 1 + index * 2].toInt() and 0xFF
                            val lo = jpeg[cursor + 2 + index * 2].toInt() and 0xFF
                            (hi shl 8) or lo
                        }
                    }
                    tables.add(JpegQuantTable(id, precision, values))
                    cursor += needed
                }
            }
            offset += 2 + length
        }
        return tables
    }

    fun trailingAfterEoi(jpeg: ByteArray): Int {
        for (index in jpeg.size - 2 downTo 0) {
            if (jpeg[index] == 0xFF.toByte() && jpeg[index + 1] == 0xD9.toByte()) {
                return jpeg.size - (index + 2)
            }
        }
        return 0
    }

    // Hilfsfunktion für strukturierte Tests: Little-Endian-Integer aus Puffer.
    internal fun readLe32(bytes: ByteArray, offset: Int): Int =
        ByteBuffer.wrap(bytes, offset, 4).order(ByteOrder.LITTLE_ENDIAN).int
}
