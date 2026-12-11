package dev.vaultlens.crypto

import java.io.File
import java.io.RandomAccessFile
import java.security.SecureRandom

/**
 * Best-effort-Löschung von Zwischendateien und Schlüsselmaterial.
 *
 * Auf Flash-Speichern mit Wear-Leveling ist ein physisches Überschreiben nicht
 * garantierbar (TRIM/FTL). Für gerichtsverwertbare Abläufe zählt deshalb die
 * kryptografische Vernichtung: der Schlüssel wird verworfen, nicht die Datei.
 */
object SecureWipe {

    private const val CHUNK = 64 * 1024

    fun zero(vararg arrays: ByteArray?) = DualKeyDerivation.wipe(*arrays)

    fun overwriteFile(file: File, passes: Int = 1) {
        if (!file.isFile) return
        val random = SecureRandom()
        val buffer = ByteArray(CHUNK)
        RandomAccessFile(file, "rw").use { raf ->
            repeat(passes) {
                raf.seek(0)
                var remaining = raf.length()
                while (remaining > 0) {
                    random.nextBytes(buffer)
                    val n = minOf(buffer.size.toLong(), remaining).toInt()
                    raf.write(buffer, 0, n)
                    remaining -= n
                }
                raf.fd.sync()
            }
        }
    }

    fun overwriteAndDelete(file: File, passes: Int = 1) {
        if (!file.exists()) return
        if (file.isDirectory) {
            file.listFiles()?.forEach { overwriteAndDelete(it, passes) }
            file.delete()
            return
        }
        overwriteFile(file, passes)
        if (!file.delete()) {
            // Kein stillschweigendes Verschlucken: Aufrufer soll den Zustand sehen.
            throw IllegalStateException("Datei konnte nach Überschreiben nicht gelöscht werden: ${file.absolutePath}")
        }
    }
}
