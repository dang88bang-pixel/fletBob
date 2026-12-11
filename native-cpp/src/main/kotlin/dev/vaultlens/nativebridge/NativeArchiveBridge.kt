package dev.vaultlens.nativebridge

import android.os.ParcelFileDescriptor
import org.json.JSONObject
import java.io.File

data class ArchiveEntryInfo(
    val path: String,
    val size: Long,
    val isDir: Boolean,
    val isSymlink: Boolean,
    val isEncrypted: Boolean,
    val pathTraversalWarning: Boolean
)

data class ArchiveInspectionResult(
    val ok: Boolean,
    val format: String,
    val filter: String,
    val totalUncompressedBytes: Long,
    val truncated: Boolean,
    val entries: List<ArchiveEntryInfo>,
    val zipBombSuspected: Boolean,
    val error: String? = null
) {
    val encryptedEntryCount: Int get() = entries.count { it.isEncrypted }
    val traversalEntryCount: Int get() = entries.count { it.pathTraversalWarning }
    val symlinkEntryCount: Int get() = entries.count { it.isSymlink }
}

/**
 * Kotlin-Brücke zu `libvaultlens_native.so` (libarchive 3.8.11).
 *
 * Alle Lesezugriffe laufen über duplizierte File-Descriptors; das Original-FD
 * bleibt unangetastet. Extraktion ist auf einzelne, geprüfte Einträge begrenzt
 * (kein `..`, keine Symlinks, hartes Byte-Limit).
 */
object NativeArchiveBridge {

    /** Wird bei Nichtverfügbarkeit der Native-Library gesetzt statt die App zu beenden. */
    @Volatile
    var loadError: String? = null
        private set

    val isAvailable: Boolean get() = loadError == null

    init {
        loadError = try {
            System.loadLibrary("vaultlens_native")
            null
        } catch (t: Throwable) {
            "libvaultlens_native.so nicht ladbar: ${t.message}"
        }
    }

    external fun nativeVersion(): String
    private external fun nativeListArchive(archiveFd: Int, maxEntries: Int): String
    private external fun nativeExtractEntryToFd(
        archiveFd: Int,
        targetPath: String,
        outFd: Int,
        maxBytes: Long
    ): Int
    private external fun nativeHashFdSha256(fd: Int): String

    fun versionOrError(): String = loadError ?: nativeVersion()

    fun inspectArchive(
        pfd: ParcelFileDescriptor,
        compressedSizeBytes: Long,
        maxEntries: Int = 5000,
        maxRatioThreshold: Double = 100.0
    ): ArchiveInspectionResult {
        loadError?.let { return failure(it) }
        val rawJson = nativeListArchive(pfd.fd, maxEntries)
        val obj = JSONObject(rawJson)
        if (!obj.optBoolean("ok", false)) {
            return failure(obj.optString("error", "Unbekannter nativer Archivfehler"))
        }

        val entriesJson = obj.optJSONArray("entries")
        val entries = ArrayList<ArchiveEntryInfo>(entriesJson?.length() ?: 0)
        if (entriesJson != null) {
            for (i in 0 until entriesJson.length()) {
                val e = entriesJson.getJSONObject(i)
                entries.add(
                    ArchiveEntryInfo(
                        path = e.optString("path"),
                        size = e.optLong("size", 0L),
                        isDir = e.optBoolean("isDir", false),
                        isSymlink = e.optBoolean("isSymlink", false),
                        isEncrypted = e.optBoolean("isEncrypted", false),
                        pathTraversalWarning = e.optBoolean("pathTraversalWarning", false)
                    )
                )
            }
        }

        val totalUncompressed = obj.optLong("totalUncompressedBytes", 0L)
        val ratio = if (compressedSizeBytes > 0) {
            totalUncompressed.toDouble() / compressedSizeBytes.toDouble()
        } else {
            0.0
        }

        return ArchiveInspectionResult(
            ok = true,
            format = obj.optString("format", "unbekannt"),
            filter = obj.optString("filter", "none"),
            totalUncompressedBytes = totalUncompressed,
            truncated = obj.optBoolean("truncated", false),
            entries = entries,
            zipBombSuspected = ratio > maxRatioThreshold && totalUncompressed > 50L * 1024L * 1024L
        )
    }

    fun inspectArchiveFile(file: File, maxEntries: Int = 5000): ArchiveInspectionResult =
        ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY).use { pfd ->
            inspectArchive(pfd, file.length(), maxEntries)
        }

    fun extractEntrySafely(
        archivePfd: ParcelFileDescriptor,
        entryPath: String,
        targetFile: File,
        maxBytes: Long = 100L * 1024L * 1024L
    ): Result<File> {
        loadError?.let { return Result.failure(IllegalStateException(it)) }
        targetFile.parentFile?.mkdirs()
        ParcelFileDescriptor.open(
            targetFile,
            ParcelFileDescriptor.MODE_CREATE or
                ParcelFileDescriptor.MODE_TRUNCATE or
                ParcelFileDescriptor.MODE_WRITE_ONLY
        ).use { outPfd ->
            val rc = nativeExtractEntryToFd(archivePfd.fd, entryPath, outPfd.fd, maxBytes)
            return when (rc) {
                0 -> Result.success(targetFile)
                -2 -> Result.failure(SecurityException("Path-Traversal blockiert: $entryPath"))
                -5 -> Result.failure(SecurityException("Symlink-Extraktion verboten: $entryPath"))
                -7 -> Result.failure(SecurityException("Extraktionslimit ($maxBytes Byte) überschritten: $entryPath"))
                -4 -> Result.failure(NoSuchElementException("Eintrag nicht im Archiv: $entryPath"))
                else -> Result.failure(IllegalStateException("Extraktion fehlgeschlagen (Code $rc)"))
            }
        }
    }

    fun sha256(pfd: ParcelFileDescriptor): String = if (loadError != null) "" else nativeHashFdSha256(pfd.fd)

    fun sha256(file: File): String =
        ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY).use { sha256(it) }

    private fun failure(message: String) = ArchiveInspectionResult(
        ok = false,
        format = "unbekannt",
        filter = "none",
        totalUncompressedBytes = 0L,
        truncated = false,
        entries = emptyList(),
        zipBombSuspected = false,
        error = message
    )
}
