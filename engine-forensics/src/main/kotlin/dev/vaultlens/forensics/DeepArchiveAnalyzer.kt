package dev.vaultlens.forensics

import android.os.ParcelFileDescriptor
import dev.vaultlens.model.Sha256
import dev.vaultlens.nativebridge.NativeArchiveBridge
import java.io.File

data class NestedArchiveFinding(
    val depth: Int,
    val containerPath: String,
    val format: String,
    val filter: String,
    val entryCount: Int,
    val totalUncompressedBytes: Long,
    val encryptedEntries: List<String>,
    val pathTraversalEntries: List<String>,
    val symlinkEntries: List<String>,
    val zipBombSuspected: Boolean,
    val truncated: Boolean
)

data class DeepArchiveReport(
    val rootSha256: String,
    val nativeEngineVersion: String,
    val findings: List<NestedArchiveFinding>,
    val totalRiskFlags: List<String>,
    val nativeAvailable: Boolean
)

/**
 * Rekursive Archiv-Tiefenanalyse über libarchive 3.8.11.
 *
 * Verschachtelte Archive werden maximal [maxDepth] Ebenen tief und nur bis zu
 * [maxNestedExtractBytes] je Eintrag entpackt. Zip-Bomben, Path-Traversal,
 * Symlinks und verschlüsselte Einträge werden gemeldet, nicht "repariert".
 */
class DeepArchiveAnalyzer(private val scratchDir: File) {

    companion object {
        private val ARCHIVE_EXTENSIONS = setOf(
            "zip", "tar", "gz", "tgz", "cpio", "jar", "apk", "docx", "xlsx", "pptx", "7z", "bz2", "xz", "zst"
        )
        private const val MAX_NESTED_CANDIDATES = 10
    }

    fun analyzeRecursively(
        archiveFile: File,
        maxDepth: Int = 4,
        maxNestedExtractBytes: Long = 25L * 1024L * 1024L
    ): DeepArchiveReport {
        require(archiveFile.isFile) { "Archivdatei fehlt: ${archiveFile.absolutePath}" }
        val findings = mutableListOf<NestedArchiveFinding>()
        val risks = mutableListOf<String>()

        val sessionDir = File(scratchDir, "arch_scan_${System.currentTimeMillis()}").apply { mkdirs() }
        val nativeAvailable = NativeArchiveBridge.isAvailable
        if (!nativeAvailable) {
            risks.add("Native-Engine nicht verfügbar: ${NativeArchiveBridge.versionOrError()}")
        }
        try {
            if (nativeAvailable) {
                inspectNode(archiveFile, archiveFile.name, 0, maxDepth, maxNestedExtractBytes, sessionDir, findings, risks)
            }
        } finally {
            sessionDir.deleteRecursively()
        }

        return DeepArchiveReport(
            rootSha256 = Sha256.ofFile(archiveFile),
            nativeEngineVersion = NativeArchiveBridge.versionOrError(),
            findings = findings,
            totalRiskFlags = risks.distinct(),
            nativeAvailable = nativeAvailable
        )
    }

    private fun inspectNode(
        file: File,
        displayPath: String,
        depth: Int,
        maxDepth: Int,
        maxNestedBytes: Long,
        sessionDir: File,
        findings: MutableList<NestedArchiveFinding>,
        risks: MutableList<String>
    ) {
        ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY).use { pfd ->
            val result = NativeArchiveBridge.inspectArchive(pfd, file.length())
            if (!result.ok) {
                risks.add("Archiv '$displayPath' nicht lesbar: ${result.error}")
                return
            }

            val encrypted = result.entries.filter { it.isEncrypted }.map { it.path }
            val traversals = result.entries.filter { it.pathTraversalWarning }.map { it.path }
            val symlinks = result.entries.filter { it.isSymlink }.map { it.path }

            findings.add(
                NestedArchiveFinding(
                    depth = depth,
                    containerPath = displayPath,
                    format = result.format,
                    filter = result.filter,
                    entryCount = result.entries.size,
                    totalUncompressedBytes = result.totalUncompressedBytes,
                    encryptedEntries = encrypted,
                    pathTraversalEntries = traversals,
                    symlinkEntries = symlinks,
                    zipBombSuspected = result.zipBombSuspected,
                    truncated = result.truncated
                )
            )

            if (result.zipBombSuspected) risks.add("KRITISCH: Zip-Bomb-Verdacht in '$displayPath'")
            if (traversals.isNotEmpty()) {
                risks.add("KRITISCH: Path-Traversal in '$displayPath' (${traversals.size} Einträge)")
            }
            if (symlinks.isNotEmpty()) risks.add("WARNUNG: Symlinks in '$displayPath' (${symlinks.size})")
            if (encrypted.isNotEmpty()) risks.add("INFO: Verschlüsselte Einträge in '$displayPath' (${encrypted.size})")
            if (result.truncated) risks.add("HINWEIS: Eintragsliste in '$displayPath' wurde gekürzt")

            if (depth >= maxDepth || result.zipBombSuspected) return

            val candidates = result.entries
                .filter { entry ->
                    !entry.isDir && !entry.isSymlink && !entry.isEncrypted && !entry.pathTraversalWarning &&
                        entry.size in 1..maxNestedBytes &&
                        entry.path.substringAfterLast('.', "").lowercase() in ARCHIVE_EXTENSIONS
                }
                .take(MAX_NESTED_CANDIDATES)

            for ((index, entry) in candidates.withIndex()) {
                val safeName = entry.path.substringAfterLast('/').replace(Regex("[^A-Za-z0-9._-]"), "_")
                val child = File(sessionDir, "d${depth}_${index}_$safeName")
                val extraction = NativeArchiveBridge.extractEntrySafely(pfd, entry.path, child, maxNestedBytes)
                if (extraction.isSuccess) {
                    try {
                        inspectNode(
                            file = child,
                            displayPath = "$displayPath -> ${entry.path}",
                            depth = depth + 1,
                            maxDepth = maxDepth,
                            maxNestedBytes = maxNestedBytes,
                            sessionDir = sessionDir,
                            findings = findings,
                            risks = risks
                        )
                    } finally {
                        child.delete()
                    }
                } else {
                    risks.add("HINWEIS: '$displayPath/${entry.path}' nicht entpackbar: ${extraction.exceptionOrNull()?.message}")
                }
            }
        }
    }
}
