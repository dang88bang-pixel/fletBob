package dev.vaultlens.usb

import java.io.File
import java.nio.charset.StandardCharsets

data class NbuRecord(
    val kind: String,
    val preview: String,
    val rawContent: String
)

data class NbuInspectionResult(
    val isValidNbuHeader: Boolean,
    val fileSizeBytes: Long,
    val scannedBytes: Int,
    val vcards: List<NbuRecord>,
    val smsMessages: List<NbuRecord>,
    val calendarItems: List<NbuRecord>,
    val embeddedJpegCount: Int,
    val notes: List<String>
)

/**
 * Forensischer Read-Only-Parser für Nokia-PC-Suite-/Ovi-Suite-`.nbu`-Backups
 * (Nokia E72 / Symbian S60v3 FP2).
 *
 * Das .nbu-Containerformat ist proprietär und nicht offiziell dokumentiert.
 * Dieser Parser arbeitet deshalb bewusst **carving-basiert**: er sucht die
 * textbasierten Objekte (vCard, vMsg, vCalendar), die Nokia in Backups
 * unverschlüsselt ablegt, in den Rohbytes – sowohl als 8-Bit-Text als auch als
 * UTF-16LE. Er behauptet nicht, die Containerstruktur vollständig zu verstehen,
 * und liefert deshalb transparent den Scan-Umfang mit.
 */
object NokiaNbuParser {

    /** Bekannte Nokia-/Symbian-Backup-Signaturen (S60v2/S60v3, PC Suite 6/7). */
    private val NBU_MAGICS: List<ByteArray> = listOf(
        byteArrayOf(0xCC.toByte(), 0x52, 0x33, 0xFC.toByte()),
        byteArrayOf(0xCC.toByte(), 0x53, 0x33, 0xFC.toByte())
    )

    private const val MAX_SCAN_BYTES = 64 * 1024 * 1024
    private const val MAX_RECORDS_PER_KIND = 2000

    fun inspect(nbuFile: File, maxBytesToScan: Int = MAX_SCAN_BYTES): NbuInspectionResult {
        require(nbuFile.isFile) { "NBU-Datei existiert nicht: ${nbuFile.absolutePath}" }
        val scanLimit = minOf(nbuFile.length(), maxBytesToScan.toLong()).toInt()
        val bytes = ByteArray(scanLimit)
        nbuFile.inputStream().use { input ->
            var offset = 0
            while (offset < scanLimit) {
                val read = input.read(bytes, offset, scanLimit - offset)
                if (read <= 0) break
                offset += read
            }
        }

        val magicOk = NBU_MAGICS.any { magic ->
            bytes.size >= magic.size && bytes.copyOfRange(0, magic.size).contentEquals(magic)
        }

        val latin = String(bytes, StandardCharsets.ISO_8859_1)
        val utf16 = String(bytes, StandardCharsets.UTF_16LE)

        val vcards = merge(
            extractBlocks(latin, "BEGIN:VCARD", "END:VCARD", "VCARD"),
            extractBlocks(utf16, "BEGIN:VCARD", "END:VCARD", "VCARD")
        )
        val vmsgs = merge(
            extractBlocks(latin, "BEGIN:VMSG", "END:VMSG", "VMSG"),
            extractBlocks(utf16, "BEGIN:VMSG", "END:VMSG", "VMSG")
        )
        val vcals = merge(
            extractBlocks(latin, "BEGIN:VCALENDAR", "END:VCALENDAR", "VCALENDAR"),
            extractBlocks(utf16, "BEGIN:VCALENDAR", "END:VCALENDAR", "VCALENDAR")
        )

        val jpegCount = countSignature(bytes, byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte()))
        val bitmapCount = countSignature(bytes, byteArrayOf(0x42, 0x4D))
        val notes = buildList {
            if (!magicOk) add("Keine bekannte .nbu-Signatur – Datei wird als Rohscan behandelt.")
            if (scanLimit < nbuFile.length()) {
                add("Nur $scanLimit von ${nbuFile.length()} Byte gescannt (Limit).")
            }
            if (jpegCount > 0) add("$jpegCount JPEG-Signatur(en) gefunden; Fotos können als Anhänge vorliegen.")
            if (bitmapCount > 0) add("$bitmapCount BMP-Signatur(en) gefunden.")
        }

        return NbuInspectionResult(
            isValidNbuHeader = magicOk,
            fileSizeBytes = nbuFile.length(),
            scannedBytes = scanLimit,
            vcards = vcards,
            smsMessages = vmsgs,
            calendarItems = vcals,
            embeddedJpegCount = jpegCount,
            notes = notes
        )
    }

    private fun merge(a: List<NbuRecord>, b: List<NbuRecord>): List<NbuRecord> =
        (a + b).distinctBy { it.rawContent }.take(MAX_RECORDS_PER_KIND)

    private fun extractBlocks(
        haystack: String,
        startMarker: String,
        endMarker: String,
        kind: String
    ): List<NbuRecord> {
        val out = mutableListOf<NbuRecord>()
        var index = 0
        while (index < haystack.length && out.size < MAX_RECORDS_PER_KIND) {
            val start = haystack.indexOf(startMarker, index)
            if (start < 0) break
            val end = haystack.indexOf(endMarker, start + startMarker.length)
            if (end < 0) break
            val endExclusive = end + endMarker.length
            val raw = haystack.substring(start, minOf(endExclusive, start + 32 * 1024))
            val preview = raw.lineSequence()
                .firstOrNull { line ->
                    line.startsWith("FN:") || line.startsWith("N:") || line.startsWith("TEL") ||
                        line.startsWith("SUMMARY:") || line.startsWith("SUBJECT:")
                }
                ?.substringAfter(':')
                ?.trim()
                ?: raw.lineSequence().first().take(80).trim()
            out.add(NbuRecord(kind = kind, preview = preview.ifEmpty { "(ohne Betreff)" }, rawContent = raw))
            index = endExclusive
        }
        return out
    }

    private fun countSignature(data: ByteArray, signature: ByteArray): Int {
        if (signature.isEmpty() || data.size < signature.size) return 0
        var count = 0
        var i = 0
        while (i <= data.size - signature.size) {
            var match = true
            for (j in signature.indices) {
                if (data[i + j] != signature[j]) {
                    match = false
                    break
                }
            }
            if (match) {
                count++
                i += signature.size
            } else {
                i++
            }
        }
        return count
    }
}
