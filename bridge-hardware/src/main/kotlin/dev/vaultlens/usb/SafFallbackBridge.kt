package dev.vaultlens.usb

import android.content.Context
import android.net.Uri
import android.provider.DocumentsContract
import androidx.documentfile.provider.DocumentFile
import java.io.File
import java.security.MessageDigest

data class SafEntry(
    val uri: Uri,
    val displayPath: String,
    val isDirectory: Boolean,
    val sizeBytes: Long,
    val lastModified: Long
)

/**
 * SAF-Fallback (androidx.documentfile) für Medien, die libaums nicht zuverlässig
 * lesen kann: exFAT/NTFS, SCSI-Timeouts und FAT32-Verzeichnisse mit sehr vielen
 * Einträgen.
 *
 * Die Klasse erzwingt ausschließlich lesende Zugriffe (`listFiles`, `openInputStream`).
 */
class SafFallbackBridge(private val context: Context) {

    fun inspect(treeUri: Uri, maxEntries: Int = 5000): List<SafEntry> {
        val root = DocumentFile.fromTreeUri(context, treeUri)
            ?: throw IllegalArgumentException("SAF-Baum-URI nicht lesbar: $treeUri")
        require(root.isDirectory) { "SAF-URI zeigt auf keine Verzeichnisstruktur." }
        val out = mutableListOf<SafEntry>()
        walk(root, root.name ?: "/", out, maxEntries)
        return out
    }

    fun copyToVault(
        sourceUri: Uri,
        destination: File,
        maxBytes: Long = 4L * 1024L * 1024L * 1024L
    ): String {
        val resolver = context.contentResolver
        destination.parentFile?.mkdirs()
        val digest = MessageDigest.getInstance("SHA-256")
        var total = 0L
        resolver.openInputStream(sourceUri)?.use { input ->
            destination.outputStream().use { output ->
                val buffer = ByteArray(64 * 1024)
                while (true) {
                    val read = input.read(buffer)
                    if (read <= 0) break
                    total += read
                    require(total <= maxBytes) { "Kopierlimit überschritten ($maxBytes Byte)." }
                    digest.update(buffer, 0, read)
                    output.write(buffer, 0, read)
                }
            }
        } ?: throw IllegalStateException("Quelle nicht lesbar: $sourceUri")
        return digest.digest().joinToString("") { "%02x".format(it) }
    }

    /** Liefert den relativen Pfad innerhalb des SAF-Baums (nur Anzeige, kein Dateisystempfad). */
    fun displayPathFor(treeUri: Uri, documentUri: Uri): String {
        val treeId = runCatching { DocumentsContract.getTreeDocumentId(treeUri) }.getOrNull()
        val docId = runCatching { DocumentsContract.getDocumentId(documentUri) }.getOrNull()
        if (treeId == null || docId == null) return documentUri.toString()
        val relative = docId.removePrefix(treeId).trimStart('/', ':')
        return "/" + relative.ifEmpty { documentUri.lastPathSegment ?: "unbenannt" }
    }

    private fun walk(dir: DocumentFile, prefix: String, out: MutableList<SafEntry>, maxEntries: Int) {
        if (out.size >= maxEntries) return
        val children = dir.listFiles()
        for (child in children) {
            if (out.size >= maxEntries) return
            val path = if (prefix.endsWith("/")) "$prefix${child.name}" else "$prefix/${child.name}"
            out.add(
                SafEntry(
                    uri = child.uri,
                    displayPath = path,
                    isDirectory = child.isDirectory,
                    sizeBytes = child.length(),
                    lastModified = child.lastModified()
                )
            )
            if (child.isDirectory) walk(child, path, out, maxEntries)
        }
    }
}
