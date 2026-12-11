package dev.vaultlens.model

import kotlin.math.ln

/** Shannon-Entropie in Bit pro Byte (0.0 .. 8.0) für Triage-Entscheidungen. */
object Entropy {

    fun of(bytes: ByteArray, limit: Int = 1024 * 1024): Double {
        if (bytes.isEmpty()) return 0.0
        val n = minOf(bytes.size, limit)
        val counts = IntArray(256)
        for (i in 0 until n) counts[bytes[i].toInt() and 0xFF]++
        var entropy = 0.0
        for (count in counts) {
            if (count == 0) continue
            val p = count.toDouble() / n
            entropy -= p * (ln(p) / ln(2.0))
        }
        return entropy
    }

    /**
     * Grobe, transparent dokumentierte Klassifikation. Kein Beweis, nur Triage-Hinweis.
     */
    fun classify(entropy: Double): String = when {
        entropy >= 7.9 -> "sehr hoch (komprimiert/verschlüsselt)"
        entropy >= 7.2 -> "hoch (komprimiert oder gepackt)"
        entropy >= 5.4 -> "mittel (typisch für ausführbare/strukturierte Daten)"
        entropy >= 3.5 -> "niedrig (Text/Protokoll)"
        else -> "sehr niedrig (strukturierte Textdaten)"
    }
}
