package dev.vaultlens.ai

import android.graphics.Bitmap
import com.googlecode.tesseract.android.TessBaseAPI

/**
 * Offline-OCR über tesseract4android 4.9.0 (Tesseract 5.x, OpenMP).
 *
 * Die Engine arbeitet ausschließlich auf Bitmaps im RAM und liefert
 * Wort-Bounding-Boxes für die PII-gestützte PDF-Redaktion. Ein TessBaseAPI-
 * Objekt ist nicht threadsicher und wird deshalb pro Aufruf neu aufgebaut und
 * nach der Nutzung freigegeben.
 */
class TesseractOcrEngine(private val tessData: TessDataManager) : OcrProvider {

    companion object {
        private const val MIN_CONFIDENCE = 0f
    }

    override fun isReady(languages: List<String>): Boolean = tessData.missingReason(languages) == null

    override fun missingModelReason(languages: List<String>): String? = tessData.missingReason(languages)

    override fun recognize(bitmap: Bitmap, languages: List<String>): OcrResult {
        require(languages.isNotEmpty()) { "Mindestens eine OCR-Sprache angeben." }
        val reason = tessData.missingReason(languages)
        require(reason == null) { reason!! }

        val api = try {
            TessBaseAPI()
        } catch (t: Throwable) {
            throw IllegalStateException(
                "Tesseract-JNI nicht verfügbar (${t.message}). OCR ist ohne die native " +
                    "Bibliothek deaktiviert; es werden keine Ergebnisse erfunden.",
                t
            )
        }
        try {
            val initialized = api.init(tessData.dataPath(), languages.joinToString("+"))
            require(initialized) { "Tesseract-Initialisierung fehlgeschlagen (Sprachen: $languages)." }
            api.setPageSegMode(TessBaseAPI.PageSegMode.PSM_AUTO)
            api.setImage(bitmap)
            val text = api.getUTF8Text() ?: ""

            val words = mutableListOf<OcrWord>()
            api.resultIterator?.let { iterator ->
                try {
                    do {
                        val level = TessBaseAPI.PageIteratorLevel.RIL_WORD
                        val word = iterator.getUTF8Text(level)?.trim().orEmpty()
                        if (word.isNotEmpty()) {
                            val box = iterator.getBoundingBox(level)
                            val confidence = iterator.confidence(level)
                            if (box != null && box.size == 4 && confidence >= MIN_CONFIDENCE) {
                                words.add(
                                    OcrWord(
                                        text = word,
                                        left = box[0],
                                        top = box[1],
                                        right = box[2],
                                        bottom = box[3],
                                        confidence = confidence
                                    )
                                )
                            }
                        }
                    } while (iterator.next(TessBaseAPI.PageIteratorLevel.RIL_WORD))
                } finally {
                    iterator.delete()
                }
            }

            val meanConfidence = if (words.isEmpty()) 0f else words.map { it.confidence }.average().toFloat()
            return OcrResult(
                words = words,
                fullText = text,
                meanConfidence = meanConfidence,
                imageWidth = bitmap.width,
                imageHeight = bitmap.height,
                languages = languages
            )
        } finally {
            runCatching { api.clear() }
            runCatching { api.recycle() }
        }
    }
}
