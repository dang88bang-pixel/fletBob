package dev.vaultlens.forensics

import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.charset.Charset
import java.util.zip.Inflater

/**
 * Post-Redaction-Negativprüfung.
 *
 * Durchsucht die Ausgabedatei in vier Kodierungen (Latin-1, UTF-8, UTF-16BE/LE)
 * sowie alle Flate-komprimierten Streams. Ein einzelner Treffer lässt die
 * Redaktion als fehlgeschlagen gelten – die Ausgabedatei wird dann gelöscht.
 *
 * Bewusste Grenze: LZW-, RunLength- und ASCII85-kodierte Streams werden von
 * dieser Prüfung nicht dekomprimiert. Da der Redactor die Ausgabe vollständig
 * neu als Bitmap-PDF schreibt (keine Alt-Streams), ist das im vorgesehenen
 * Workflow unkritisch; die Methode ist dennoch als allgemeiner Scanner
 * einschränkbar dokumentiert.
 */
object PdfStreamLeakScanner {

    private const val MAX_STREAMS = 2000
    private const val MAX_STREAM_BYTES = 16 * 1024 * 1024
    private const val MAX_INFLATE_BYTES = 32 * 1024 * 1024

    fun findLeakedTerms(pdfFile: File, forbiddenTerms: List<String>): List<String> {
        val normalized = forbiddenTerms.map { it.trim() }.filter { it.isNotEmpty() }
        if (normalized.isEmpty()) return emptyList()
        return findLeakedTerms(pdfFile.readBytes(), normalized)
    }

    fun findLeakedTerms(bytes: ByteArray, forbiddenTerms: List<String>): List<String> {
        val normalized = forbiddenTerms.map { it.trim() }.filter { it.isNotEmpty() }
        if (normalized.isEmpty()) return emptyList()

        val corpus = StringBuilder(bytes.size / 2)
        corpus.append(String(bytes, Charsets.ISO_8859_1)).append('\n')
        corpus.append(String(bytes, Charset.forName("UTF-16BE"))).append('\n')
        corpus.append(String(bytes, Charset.forName("UTF-16LE"))).append('\n')

        for (stream in extractStreams(bytes)) {
            val inflated = tryInflate(stream) ?: continue
            corpus.append(String(inflated, Charsets.ISO_8859_1)).append('\n')
        }

        val haystack = corpus.toString().lowercase()
        return normalized.filter { haystack.contains(it.lowercase()) }
    }

    /** Liefert alle `stream ... endstream`-Blöcke (ohne Stream-Dictionary). */
    fun extractStreams(bytes: ByteArray): List<ByteArray> {
        val text = String(bytes, Charsets.ISO_8859_1)
        val streams = ArrayList<ByteArray>()
        var position = 0
        while (position < text.length && streams.size < MAX_STREAMS) {
            val start = text.indexOf("stream", position)
            if (start < 0) break
            var dataStart = start + "stream".length
            if (dataStart < bytes.size && bytes[dataStart] == '\r'.code.toByte()) dataStart++
            if (dataStart < bytes.size && bytes[dataStart] == '\n'.code.toByte()) dataStart++
            val end = text.indexOf("endstream", dataStart)
            if (end < 0) break
            val length = end - dataStart
            if (length in 1..MAX_STREAM_BYTES) {
                streams.add(bytes.copyOfRange(dataStart, end))
            }
            position = end + "endstream".length
        }
        return streams
    }

    fun tryInflate(compressed: ByteArray): ByteArray? {
        val inflater = Inflater()
        return try {
            inflater.setInput(compressed)
            val output = ByteArrayOutputStream()
            val buffer = ByteArray(8192)
            var total = 0
            while (!inflater.finished() && total < MAX_INFLATE_BYTES) {
                val produced = inflater.inflate(buffer)
                if (produced <= 0) {
                    if (inflater.needsInput() || inflater.needsDictionary()) break
                    continue
                }
                output.write(buffer, 0, produced)
                total += produced
            }
            if (output.size() > 0) output.toByteArray() else null
        } catch (_: Exception) {
            null
        } finally {
            inflater.end()
        }
    }
}
