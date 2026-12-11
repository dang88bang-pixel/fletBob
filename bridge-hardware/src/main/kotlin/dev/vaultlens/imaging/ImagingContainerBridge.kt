package dev.vaultlens.imaging

import dev.vaultlens.model.Entropy
import dev.vaultlens.model.Sha256
import java.io.File
import java.io.RandomAccessFile

enum class ImagingFormat { RAW_DD, ANDROID_AB, AFF4, UNKNOWN }

data class ImagingInspection(
    val format: ImagingFormat,
    val sizeBytes: Long,
    val sha256: String,
    val entropy: Double,
    val entropyClass: String,
    val firstSectorSignature: String,
    val partitionHints: List<String>,
    val supported: Boolean,
    val limitation: String? = null
)

/**
 * Read-Only-Zugriff auf Imaging-Container.
 *
 * - `.dd`/`.raw`: vollständig unterstützt (Rohsektorzugriff, Hashing, Carving-Grundlage).
 * - Android-`.ab`: erkannt und gehasht; die vollständige Extraktion erfordert die
 *   tar-/zlib-Kette und ist in diesem Modul bewusst nicht vorgetäuscht.
 * - AFF4: erkannt, aber ohne eingebundene AFF4-Bibliothek nicht lesbar – die Brücke
 *   meldet das ausdrücklich, statt ein leeres Ergebnis zu liefern.
 */
class ImagingContainerBridge {

    companion object {
        private val AB_MAGIC = "ANDROID BACKUP\n".toByteArray(Charsets.US_ASCII)
        private val AFF4_MAGIC = "AFF4-".toByteArray(Charsets.US_ASCII)
        private const val SECTOR = 512
    }

    fun inspect(image: File): ImagingInspection {
        require(image.isFile) { "Abbild existiert nicht: ${image.absolutePath}" }
        val head = ByteArray(1024)
        val read = image.inputStream().use { it.read(head) }
        val signature = if (read > 0) head.copyOf(read) else ByteArray(0)

        val format = when {
            AFF4_MAGIC.indices.all { i -> i < signature.size && signature[i] == AFF4_MAGIC[i] } -> ImagingFormat.AFF4
            AB_MAGIC.indices.all { i -> i < signature.size && signature[i] == AB_MAGIC[i] } -> ImagingFormat.ANDROID_AB
            signature.size >= SECTOR -> ImagingFormat.RAW_DD
            else -> ImagingFormat.UNKNOWN
        }

        val entropy = entropyOf(image)
        return ImagingInspection(
            format = format,
            sizeBytes = image.length(),
            sha256 = Sha256.ofFile(image),
            entropy = entropy,
            entropyClass = Entropy.classify(entropy),
            firstSectorSignature = describeBootSector(image),
            partitionHints = partitionHints(image),
            supported = format == ImagingFormat.RAW_DD,
            limitation = when (format) {
                ImagingFormat.RAW_DD -> null
                ImagingFormat.ANDROID_AB ->
                    "Android-.ab erkannt: Hash/Entropie verfügbar, vollständige Dekodierung (tar/zlib) nicht in diesem Modul."
                ImagingFormat.AFF4 ->
                    "AFF4 erkannt: ohne eingebundene AFF4-Bibliothek nicht lesbar; Konvertierung nach .dd erforderlich."
                ImagingFormat.UNKNOWN -> "Kein bekanntes Imaging-Format erkannt."
            }
        )
    }

    /** Liest einen Sektorbereich strikt lesend (für Carving/Hex-Vorschau). */
    fun readRange(image: File, offset: Long, length: Int): ByteArray {
        require(offset >= 0) { "Offset darf nicht negativ sein." }
        require(length in 1..(16 * 1024 * 1024)) { "Länge außerhalb des erlaubten Bereichs." }
        require(offset + length <= image.length()) { "Bereich liegt außerhalb des Abbilds." }
        RandomAccessFile(image, "r").use { raf ->
            val out = ByteArray(length)
            raf.seek(offset)
            raf.readFully(out)
            return out
        }
    }

    fun entropyOf(image: File, sampleBytes: Int = 1024 * 1024): Double {
        val length = minOf(image.length(), sampleBytes.toLong()).toInt()
        if (length == 0) return 0.0
        val sample = ByteArray(length)
        image.inputStream().use { input ->
            var offset = 0
            while (offset < length) {
                val read = input.read(sample, offset, length - offset)
                if (read <= 0) break
                offset += read
            }
        }
        return Entropy.of(sample)
    }

    private fun describeBootSector(image: File): String {
        if (image.length() < SECTOR) return "zu kurz für einen Bootsektor"
        val sector = readRange(image, 0, SECTOR)
        if (sector[510] == 0x55.toByte() && sector[511] == 0xAA.toByte()) {
            val oem = String(sector, 3, 8, Charsets.US_ASCII).trim()
            val fsType = String(sector, 54, 8, Charsets.US_ASCII).trim()
            return "MBR/Bootsektor (0x55AA), OEM='$oem', FS-Typ='$fsType'"
        }
        val gpt = String(sector, 0, 8, Charsets.US_ASCII)
        if (gpt == "EFI PART") return "GPT-Header"
        return "keine MBR/GPT-Signatur"
    }

    private fun partitionHints(image: File): List<String> {
        if (image.length() < SECTOR * 2) return emptyList()
        val mbr = readRange(image, 0, SECTOR)
        if (!(mbr[510] == 0x55.toByte() && mbr[511] == 0xAA.toByte())) return emptyList()
        val hints = mutableListOf<String>()
        for (index in 0 until 4) {
            val base = 446 + index * 16
            val type = mbr[base + 4].toInt() and 0xFF
            if (type == 0) continue
            val startLba = le32(mbr, base + 8)
            val sectors = le32(mbr, base + 12)
            val name = when (type) {
                0x01 -> "FAT12"
                0x04, 0x06, 0x0E -> "FAT16"
                0x0B, 0x0C -> "FAT32"
                0x07 -> "NTFS/exFAT"
                0x83 -> "Linux ext"
                0xEE -> "GPT protective"
                else -> "Typ 0x%02x".format(type)
            }
            hints.add("Partition ${index + 1}: $name, Start-LBA $startLba, Sektoren $sectors")
        }
        return hints
    }

    private fun le32(bytes: ByteArray, offset: Int): Long =
        (bytes[offset].toLong() and 0xFF) or
            ((bytes[offset + 1].toLong() and 0xFF) shl 8) or
            ((bytes[offset + 2].toLong() and 0xFF) shl 16) or
            ((bytes[offset + 3].toLong() and 0xFF) shl 24)
}
