package dev.vaultlens.ai

import android.graphics.Bitmap
import dev.vaultlens.forensics.NormalizedRedactionRect

data class OcrWord(
    val text: String,
    val left: Int,
    val top: Int,
    val right: Int,
    val bottom: Int,
    val confidence: Float
)

data class OcrResult(
    val words: List<OcrWord>,
    val fullText: String,
    val meanConfidence: Float,
    val imageWidth: Int,
    val imageHeight: Int,
    val languages: List<String>
)

interface OcrProvider {
    fun isReady(languages: List<String>): Boolean
    fun missingModelReason(languages: List<String>): String?
    fun recognize(bitmap: Bitmap, languages: List<String>): OcrResult
}

/**
 * Übersetzt PII-Treffer aus OCR-Wörtern in normalisierte Redaktionsflächen.
 *
 * Die Fläche wird großzügig gepolstert, weil OCR-Bounding-Boxes Buchstaben
 * gelegentlich knapp beschneiden. Der Planer entscheidet nichts – er liefert
 * nur Vorschläge, die der Nutzer bestätigen muss.
 */
object PiiRedactionPlanner {

    data class RedactionSuggestion(
        val match: PiiMatch,
        val rect: NormalizedRedactionRect,
        val contextSnippet: String
    )

    fun plan(
        result: OcrResult,
        pageIndex: Int,
        contextPaddingWords: Int = 6
    ): List<RedactionSuggestion> {
        if (result.imageWidth <= 0 || result.imageHeight <= 0) return emptyList()
        val suggestions = mutableListOf<RedactionSuggestion>()

        for (word in result.words) {
            if (word.text.isBlank()) continue
            val local = PiiDetector.detect(word.text)
            if (local.isEmpty()) continue

            val wordIndex = result.words.indexOf(word).coerceAtLeast(0)
            val contextStart = (wordIndex - contextPaddingWords).coerceAtLeast(0)
            val contextEnd = (wordIndex + contextPaddingWords + 1).coerceAtMost(result.words.size)
            val snippet = result.words.subList(contextStart, contextEnd).joinToString(" ") { it.text }

            val padX = (word.right - word.left) * 0.05f + 2f
            val padY = (word.bottom - word.top) * 0.15f + 2f
            val left = ((word.left - padX) / result.imageWidth).coerceIn(0f, 1f)
            val top = ((word.top - padY) / result.imageHeight).coerceIn(0f, 1f)
            val right = ((word.right + padX) / result.imageWidth).coerceIn(0f, 1f)
            val bottom = ((word.bottom + padY) / result.imageHeight).coerceIn(0f, 1f)
            if (right <= left || bottom <= top) continue

            for (match in local) {
                suggestions.add(
                    RedactionSuggestion(
                        match = match,
                        rect = NormalizedRedactionRect(pageIndex, left, top, right, bottom),
                        contextSnippet = snippet
                    )
                )
            }
        }
        return suggestions.distinctBy { it.rect }
    }
}
