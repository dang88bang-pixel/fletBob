package dev.vaultlens.forensics

import android.util.Xml
import org.xmlpull.v1.XmlPullParser
import java.io.File
import java.io.InputStream
import java.nio.charset.StandardCharsets
import java.util.zip.ZipFile

data class OfficeDeepAnalysis(
    val formatKind: String,
    val metadata: Map<String, String>,
    val hasMacrosVba: Boolean,
    val hiddenSheets: List<String>,
    val commentsCount: Int,
    val trackedDeletionsCount: Int,
    val trackedInsertionsCount: Int,
    val externalLinks: List<String>,
    val embeddedObjects: List<String>,
    val ole2Streams: List<String>,
    val riskFlags: List<String>
)

/**
 * Office-Tiefenanalyse für OOXML (docx/xlsx/pptx) und Legacy-OLE2 (doc/xls/ppt).
 *
 * OOXML: Metadaten, Makros, versteckte Tabellenblätter, Kommentare,
 * Track-Changes, externe Relationen, eingebettete Objekte.
 *
 * OLE2: vollständiger CFB-Directory-Parser ([CfbReader]) inklusive VBA-Storage-
 * Erkennung und extrahierbarer Stream-Namen.
 */
class OfficeDeepAnalyzer {

    companion object {
        private val OLE2_MAGIC = byteArrayOf(
            0xD0.toByte(), 0xCF.toByte(), 0x11, 0xE0.toByte(),
            0xA1.toByte(), 0xB1.toByte(), 0x1A, 0xE1.toByte()
        )
        private val ZIP_MAGIC = byteArrayOf(0x50, 0x4B, 0x03, 0x04)
    }

    fun analyzeReadOnly(officeFile: File): OfficeDeepAnalysis {
        require(officeFile.isFile) { "Office-Datei fehlt: ${officeFile.absolutePath}" }
        val head = ByteArray(8)
        val read = officeFile.inputStream().use { it.read(head) }
        return when {
            read >= 4 && head.copyOfRange(0, 4).contentEquals(ZIP_MAGIC) -> analyzeOoxml(officeFile)
            read >= 8 && head.contentEquals(OLE2_MAGIC) -> analyzeOle2(officeFile)
            else -> OfficeDeepAnalysis(
                formatKind = "UNBEKANNT",
                metadata = emptyMap(),
                hasMacrosVba = false,
                hiddenSheets = emptyList(),
                commentsCount = 0,
                trackedDeletionsCount = 0,
                trackedInsertionsCount = 0,
                externalLinks = emptyList(),
                embeddedObjects = emptyList(),
                ole2Streams = emptyList(),
                riskFlags = listOf("Weder OOXML-(ZIP)- noch OLE2-Signatur erkannt.")
            )
        }
    }

    private fun analyzeOoxml(file: File): OfficeDeepAnalysis {
        val metadata = linkedMapOf<String, String>()
        val hiddenSheets = mutableListOf<String>()
        val externalLinks = linkedSetOf<String>()
        val embeddedObjects = mutableListOf<String>()
        var hasMacros = false
        var comments = 0
        var deletions = 0
        var insertions = 0
        var kind = "OOXML"

        ZipFile(file).use { zip ->
            val names = java.util.Collections.list(zip.entries()).map { it.name }
            kind = when {
                names.any { it.startsWith("word/") } -> "OOXML_DOCX"
                names.any { it.startsWith("xl/") } -> "OOXML_XLSX"
                names.any { it.startsWith("ppt/") } -> "OOXML_PPTX"
                else -> "OOXML_GENERIC"
            }

            for (name in names) {
                when {
                    name.endsWith("vbaProject.bin", ignoreCase = true) -> hasMacros = true
                    name.contains("/embeddings/", ignoreCase = true) -> embeddedObjects.add(name)
                    name == "docProps/core.xml" || name == "docProps/app.xml" ->
                        zip.getInputStream(zip.getEntry(name)).use { parseMetadataXml(it, metadata) }
                    name == "xl/workbook.xml" ->
                        zip.getInputStream(zip.getEntry(name)).use { parseHiddenSheets(it, hiddenSheets) }
                    name.endsWith(".rels") ->
                        zip.getInputStream(zip.getEntry(name)).use { parseExternalRelations(it, externalLinks) }
                    name.contains("comments", ignoreCase = true) && name.endsWith(".xml") ->
                        zip.getInputStream(zip.getEntry(name)).use { comments += countTag(it, "comment") }
                    name == "word/document.xml" -> {
                        val counts = zip.getInputStream(zip.getEntry(name)).use { countTrackChanges(it) }
                        deletions += counts.first
                        insertions += counts.second
                    }
                }
            }
        }

        val flags = buildList {
            if (hasMacros) add("KRITISCH: VBA-Makros (vbaProject.bin)")
            if (externalLinks.isNotEmpty()) add("WARNUNG: ${externalLinks.size} externe Relation(en)")
            if (hiddenSheets.isNotEmpty()) add("FORENSIK: Versteckte Tabellenblätter: ${hiddenSheets.joinToString()}")
            if (deletions > 0 || insertions > 0) {
                add("FORENSIK: Track-Changes vorhanden ($deletions Löschungen, $insertions Einfügungen)")
            }
            if (comments > 0) add("DATENSCHUTZ: $comments Kommentar(e)")
            if (embeddedObjects.isNotEmpty()) add("HINWEIS: ${embeddedObjects.size} eingebettete(s) Objekt(e)")
        }

        return OfficeDeepAnalysis(
            formatKind = kind,
            metadata = metadata,
            hasMacrosVba = hasMacros,
            hiddenSheets = hiddenSheets,
            commentsCount = comments,
            trackedDeletionsCount = deletions,
            trackedInsertionsCount = insertions,
            externalLinks = externalLinks.toList(),
            embeddedObjects = embeddedObjects,
            ole2Streams = emptyList(),
            riskFlags = flags
        )
    }

    private fun analyzeOle2(file: File): OfficeDeepAnalysis {
        val bytes = file.readBytes()
        val cfb = runCatching { CfbReader(bytes) }.getOrNull()
        val streams = cfb?.streams()?.map { it.name } ?: emptyList()
        val hasMacros = streams.any { name ->
            name.equals("Macros", true) || name.equals("VBA", true) ||
                name.equals("_VBA_PROJECT_CUR", true) || name.equals("dir", true) ||
                name.startsWith("PROJECT", true)
        }
        val embedded = streams.filter {
            it.contains("ObjectPool", true) || it.contains("Package", true) || it.contains("Ole10Native", true)
        }
        val links = Regex("""https?://[^\s"'<>]{4,200}""")
            .findAll(String(bytes, StandardCharsets.ISO_8859_1))
            .map { it.value }
            .distinct()
            .take(50)
            .toList()

        val flags = buildList {
            if (cfb == null) add("WARNUNG: OLE2-Struktur nicht parsebar (Header beschädigt?)")
            if (hasMacros) add("KRITISCH: Legacy-VBA-Makro-Storage erkannt")
            if (embedded.isNotEmpty()) add("HINWEIS: ${embedded.size} eingebettete(s) OLE-Objekt(e)")
            if (links.isNotEmpty()) add("HINWEIS: ${links.size} URL(s) im Binärstrom")
        }

        return OfficeDeepAnalysis(
            formatKind = "OLE2_LEGACY",
            metadata = emptyMap(),
            hasMacrosVba = hasMacros,
            hiddenSheets = emptyList(),
            commentsCount = 0,
            trackedDeletionsCount = 0,
            trackedInsertionsCount = 0,
            externalLinks = links,
            embeddedObjects = embedded,
            ole2Streams = streams,
            riskFlags = flags
        )
    }

    private fun newParser(input: InputStream): XmlPullParser = Xml.newPullParser().apply {
        setFeature(XmlPullParser.FEATURE_PROCESS_NAMESPACES, true)
        setInput(input, "UTF-8")
    }

    private fun parseMetadataXml(input: InputStream, out: MutableMap<String, String>) {
        val parser = newParser(input)
        var currentTag: String? = null
        var event = parser.eventType
        while (event != XmlPullParser.END_DOCUMENT) {
            when (event) {
                XmlPullParser.START_TAG -> currentTag = parser.name
                XmlPullParser.TEXT -> {
                    val text = parser.text?.trim().orEmpty()
                    val tag = currentTag
                    if (tag != null && text.isNotEmpty()) out[tag] = text
                }
                XmlPullParser.END_TAG -> currentTag = null
            }
            event = parser.next()
        }
    }

    private fun parseHiddenSheets(input: InputStream, out: MutableList<String>) {
        val parser = newParser(input)
        var event = parser.eventType
        while (event != XmlPullParser.END_DOCUMENT) {
            if (event == XmlPullParser.START_TAG && parser.name == "sheet") {
                val state = parser.getAttributeValue(null, "state")
                val name = parser.getAttributeValue(null, "name") ?: "unbenannt"
                if (state == "hidden" || state == "veryHidden") out.add("$name ($state)")
            }
            event = parser.next()
        }
    }

    private fun parseExternalRelations(input: InputStream, out: MutableSet<String>) {
        val parser = newParser(input)
        var event = parser.eventType
        while (event != XmlPullParser.END_DOCUMENT) {
            if (event == XmlPullParser.START_TAG && parser.name == "Relationship") {
                val mode = parser.getAttributeValue(null, "TargetMode")
                val target = parser.getAttributeValue(null, "Target")
                if (mode.equals("External", true) && !target.isNullOrBlank()) out.add(target)
            }
            event = parser.next()
        }
    }

    private fun countTag(input: InputStream, localName: String): Int {
        val parser = newParser(input)
        var count = 0
        var event = parser.eventType
        while (event != XmlPullParser.END_DOCUMENT) {
            if (event == XmlPullParser.START_TAG && parser.name == localName) count++
            event = parser.next()
        }
        return count
    }

    private fun countTrackChanges(input: InputStream): Pair<Int, Int> {
        val parser = newParser(input)
        var deletions = 0
        var insertions = 0
        var event = parser.eventType
        while (event != XmlPullParser.END_DOCUMENT) {
            if (event == XmlPullParser.START_TAG) {
                when (parser.name) {
                    "del" -> deletions++
                    "ins" -> insertions++
                }
            }
            event = parser.next()
        }
        return deletions to insertions
    }
}
