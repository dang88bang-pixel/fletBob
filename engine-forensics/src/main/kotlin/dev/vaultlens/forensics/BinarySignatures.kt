package dev.vaultlens.forensics

import dev.vaultlens.model.Entropy
import dev.vaultlens.model.Sha256
import java.io.File

data class SignatureMatch(
    val type: String,
    val mime: String,
    val offset: Int,
    val description: String
)

data class FileTriage(
    val fileName: String,
    val sizeBytes: Long,
    val sha256: String,
    val entropy: Double,
    val entropyClass: String,
    val detectedMime: String,
    val extensionMismatch: Boolean,
    val polyglotSignatures: List<SignatureMatch>,
    val notes: List<String>
)

/**
 * Signatur-basierte Triage.
 *
 * Polyglot-Erkennung bedeutet hier: mehrere Container-/Dateisignaturen sind an
 * unterschiedlichen Positionen auffindbar. Das ist ein Triage-Hinweis, kein
 * Beweis für eine manipulierte Datei.
 */
object BinarySignatures {

    private data class Signature(
        val type: String,
        val mime: String,
        val magic: ByteArray,
        val extensions: Set<String>,
        val offset: Int = 0,
        val scanAnywhere: Boolean = false
    )

    private val SIGNATURES = listOf(
        Signature("PDF", "application/pdf", "%PDF-".toByteArray(), setOf("pdf")),
        Signature("ZIP", "application/zip", byteArrayOf(0x50, 0x4B, 0x03, 0x04), setOf("zip", "docx", "xlsx", "pptx", "jar", "apk", "epub"), scanAnywhere = true),
        Signature("OLE2", "application/x-ole-storage", byteArrayOf(0xD0.toByte(), 0xCF.toByte(), 0x11, 0xE0.toByte(), 0xA1.toByte(), 0xB1.toByte(), 0x1A, 0xE1.toByte()), setOf("doc", "xls", "ppt", "msi", "msg"), scanAnywhere = true),
        Signature("SQLite", "application/vnd.sqlite3", "SQLite format 3\u0000".toByteArray(Charsets.US_ASCII), setOf("db", "sqlite", "sqlite3"), scanAnywhere = true),
        Signature("JPEG", "image/jpeg", byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte()), setOf("jpg", "jpeg")),
        Signature("PNG", "image/png", byteArrayOf(0x89.toByte(), 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A), setOf("png")),
        Signature("GIF", "image/gif", "GIF8".toByteArray(), setOf("gif")),
        Signature("ELF", "application/x-elf", byteArrayOf(0x7F, 0x45, 0x4C, 0x46), setOf("so", "elf", "bin")),
        Signature("DEX", "application/x-dex", byteArrayOf(0x64, 0x65, 0x78, 0x0A), setOf("dex")),
        Signature("GZIP", "application/gzip", byteArrayOf(0x1F, 0x8B.toByte()), setOf("gz", "tgz")),
        Signature("BZIP2", "application/x-bzip2", byteArrayOf(0x42, 0x5A, 0x68), setOf("bz2")),
        Signature("XZ", "application/x-xz", byteArrayOf(0xFD.toByte(), 0x37, 0x7A, 0x58, 0x5A, 0x00), setOf("xz")),
        Signature("7Z", "application/x-7z-compressed", byteArrayOf(0x37, 0x7A, 0xBC.toByte(), 0xAF.toByte(), 0x27, 0x1C), setOf("7z"), scanAnywhere = true),
        Signature("RAR", "application/vnd.rar", byteArrayOf(0x52, 0x61, 0x72, 0x21, 0x1A, 0x07), setOf("rar"), scanAnywhere = true),
        Signature("BDB_WALLET", "application/x-berkeley-db", byteArrayOf(0x00, 0x06, 0x15, 0x61), setOf("dat"), offset = 12),
        Signature("LEVELDB", "application/x-leveldb", byteArrayOf(0x57, 0xFB.toByte(), 0x80.toByte(), 0x8B.toByte(), 0x24, 0x75), setOf("ldb", "sst")),
        Signature("MP4", "video/mp4", "ftyp".toByteArray(), setOf("mp4", "m4a", "mov"), offset = 4),
        Signature("WAV", "audio/wav", "RIFF".toByteArray(), setOf("wav")),
        Signature("ANDROID_AB", "application/x-android-backup", "ANDROID BACKUP\n".toByteArray(), setOf("ab")),
        Signature("AFF4", "application/x-aff4", "AFF4-".toByteArray(), setOf("aff4")),
        Signature("NBU", "application/x-nokia-backup", byteArrayOf(0xCC.toByte(), 0x52, 0x33, 0xFC.toByte()), setOf("nbu")),
        Signature("VCARD", "text/vcard", "BEGIN:VCARD".toByteArray(), setOf("vcf")),
        Signature("VMSG", "message/x-nokia-vmsg", "BEGIN:VMSG".toByteArray(), setOf("vmsg")),
        Signature("PE", "application/vnd.microsoft.portable-executable", byteArrayOf(0x4D, 0x5A), setOf("exe", "dll"))
    )

    fun triage(file: File, scanBytes: Int = 4 * 1024 * 1024): FileTriage {
        require(file.isFile) { "Datei existiert nicht: ${file.absolutePath}" }
        val length = file.length()
        val limit = minOf(length, scanBytes.toLong()).toInt()
        val head = ByteArray(limit)
        file.inputStream().use { input ->
            var offset = 0
            while (offset < limit) {
                val read = input.read(head, offset, limit - offset)
                if (read <= 0) break
                offset += read
            }
        }

        val matches = SIGNATURES.mapNotNull { signature ->
            val foundAt = when {
                matchesAt(head, signature.magic, signature.offset) -> signature.offset
                signature.scanAnywhere -> indexOf(head, signature.magic, 0)
                else -> -1
            }
            if (foundAt >= 0) {
                SignatureMatch(
                    type = signature.type,
                    mime = signature.mime,
                    offset = foundAt,
                    description = signature.type
                )
            } else null
        }
        val unique = matches.distinctBy { it.type }
        val primary = unique.firstOrNull { it.offset == 0 } ?: unique.firstOrNull()
        val extension = file.extension.lowercase()
        val matchingSignature = SIGNATURES.firstOrNull { it.type == primary?.type }
        val extensionMismatch = extension.isNotEmpty() &&
            matchingSignature != null &&
            extension !in matchingSignature.extensions

        val contentEntropy = Entropy.of(head)
        return FileTriage(
            fileName = file.name,
            sizeBytes = length,
            sha256 = Sha256.ofFile(file),
            entropy = contentEntropy,
            entropyClass = Entropy.classify(contentEntropy),
            detectedMime = primary?.mime ?: "application/octet-stream",
            extensionMismatch = extensionMismatch,
            polyglotSignatures = unique,
            notes = buildList {
                if (unique.size > 1) {
                    add("Mehrere Signaturen gefunden (${unique.joinToString { it.type }}) – Polyglot-Verdacht, kein Beweis.")
                }
                if (extensionMismatch) {
                    add("Dateiendung '.$extension' passt nicht zur erkannten Signatur '${primary?.type}'.")
                }
                if (length > limit) add("Nur $limit von $length Byte für die Signaturprüfung gelesen.")
            }
        )
    }

    private fun indexOf(data: ByteArray, magic: ByteArray, from: Int): Int {
        if (magic.isEmpty() || data.size < magic.size) return -1
        var start = from
        while (start <= data.size - magic.size) {
            if (matchesAt(data, magic, start)) return start
            start++
        }
        return -1
    }

    private fun matchesAt(data: ByteArray, magic: ByteArray, offset: Int): Boolean {
        if (data.size < offset + magic.size) return false
        for (i in magic.indices) {
            if (data[offset + i] != magic[i]) return false
        }
        return true
    }
}
