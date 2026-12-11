package dev.vaultlens.ai

import java.io.File
import java.security.MessageDigest

/**
 * Verwaltet Tesseract-Sprachmodelle (`.traineddata`) ohne stille Fehlannahmen.
 *
 * Modelle werden ausschließlich nach erfolgreicher SHA-256-Prüfung installiert.
 * Fehlt ein Modell, meldet [missingReason] den konkreten Grund samt Einrichtungsweg;
 * es wird nie ein Platzhaltermodell verwendet.
 */
class TessDataManager(private val baseDir: File) {

    private val tessDataDir: File = File(baseDir, "tessdata").apply { mkdirs() }

    fun dataPath(): String = baseDir.absolutePath

    fun modelFile(language: String): File = File(tessDataDir, "$language.traineddata")

    fun hasModel(language: String): Boolean {
        val file = modelFile(language)
        return file.isFile && file.length() > 1024
    }

    fun missingReason(languages: List<String>): String? {
        val missing = languages.filterNot(::hasModel)
        if (missing.isEmpty()) return null
        return "Tesseract-Sprachmodell(e) fehlen: ${missing.joinToString()}. " +
            "Modelle für ${missing.joinToString()} als .traineddata importieren " +
            "(Airgap: per USB/SAF, sonst On-Demand-Download mit SHA-256-Prüfung)."
    }

    fun installModel(language: String, source: File, expectedSha256: String) {
        require(source.isFile) { "Quelldatei fehlt: ${source.absolutePath}" }
        require(language.matches(Regex("[a-z]{2,3}(_[a-z]+)?"))) { "Ungültiger Sprachcode: $language" }
        val actual = sha256(source)
        require(actual.equals(expectedSha256, ignoreCase = true)) {
            "SHA-256-Mismatch für ${source.name}: erwartet $expectedSha256, erhalten $actual"
        }
        source.copyTo(modelFile(language), overwrite = true)
    }

    fun deleteModel(language: String): Boolean = modelFile(language).delete()

    fun installedLanguages(): List<String> =
        tessDataDir.listFiles { file -> file.isFile && file.name.endsWith(".traineddata") }
            ?.map { it.name.removeSuffix(".traineddata") }
            ?.sorted()
            ?: emptyList()

    fun sha256(file: File): String =
        MessageDigest.getInstance("SHA-256").digest(file.readBytes()).joinToString("") { "%02x".format(it) }
}
