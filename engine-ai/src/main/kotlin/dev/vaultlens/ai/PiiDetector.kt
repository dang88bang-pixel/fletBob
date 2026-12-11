package dev.vaultlens.ai

enum class PiiKind { IBAN, CREDIT_CARD, DE_TAX_ID, EMAIL, PHONE_DE, IPV4, JWT, BIC }

data class PiiMatch(
    val kind: PiiKind,
    val value: String,
    val masked: String,
    val start: Int,
    val end: Int
)

/**
 * Checksummen-gestützte PII-Erkennung.
 *
 * Nur Treffer mit gültiger Prüfziffer werden als [PiiKind.IBAN],
 * [PiiKind.CREDIT_CARD] bzw. [PiiKind.DE_TAX_ID] gemeldet – das reduziert
 * False Positives gegenüber reinen Regex-Suchen erheblich.
 *
 * - IBAN: ISO 13616, Mod-97 == 1
 * - Kreditkarte: Luhn
 * - DE-Steuer-ID: ISO 7064 Mod 11,10
 */
object PiiDetector {

    private val IBAN_CANDIDATE = Regex("\\b[A-Z]{2}\\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,4})?\\b")
    private val CARD_CANDIDATE = Regex("\\b(?:\\d[ -]?){12,18}\\d\\b")
    private val TAX_ID_CANDIDATE = Regex("\\b\\d{2}[ ]?\\d{3}[ ]?\\d{3}[ ]?\\d{3}\\b")
    private val EMAIL = Regex("\\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}\\b")
    private val PHONE_DE = Regex("""(?:\+49|0049|0)[\s/-]?(?:\(?\d{2,5}\)?[\s/-]?){2,4}\d{2,6}\b""")
    private val IPV4 = Regex("\\b(?:(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\.){3}(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\b")
    private val JWT = Regex("\\beyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}\\b")
    private val BIC = Regex("\\b[A-Z]{4}DE[A-Z0-9]{2}(?:[A-Z0-9]{3})?\\b")

    fun detect(text: String): List<PiiMatch> {
        val matches = mutableListOf<PiiMatch>()
        collect(text, IBAN_CANDIDATE, PiiKind.IBAN, matches) { raw ->
            val compact = raw.replace(" ", "").uppercase()
            compact.length in 15..34 && ibanMod97(compact) == 1
        }
        collect(text, CARD_CANDIDATE, PiiKind.CREDIT_CARD, matches) { raw ->
            val digits = raw.filter { it.isDigit() }
            digits.length in 13..19 && luhn(digits)
        }
        collect(text, TAX_ID_CANDIDATE, PiiKind.DE_TAX_ID, matches) { raw ->
            val digits = raw.filter { it.isDigit() }
            digits.length == 11 && deTaxIdValid(digits)
        }
        collect(text, JWT, PiiKind.JWT, matches) { true }
        collect(text, EMAIL, PiiKind.EMAIL, matches) { true }
        collect(text, BIC, PiiKind.BIC, matches) { true }
        collect(text, PHONE_DE, PiiKind.PHONE_DE, matches) { raw ->
            raw.filter { it.isDigit() }.length in 8..15
        }
        collect(text, IPV4, PiiKind.IPV4, matches) { raw ->
            raw.split(".").all { it.toIntOrNull()?.let { value -> value in 0..255 } == true }
        }
        return dropOverlaps(matches)
    }

    /** IBAN-Prüfung: Buchstaben → 10..35, Zahl, Mod 97. */
    fun ibanMod97(compactIban: String): Int {
        val rearranged = compactIban.drop(4) + compactIban.take(4)
        var remainder = 0
        for (char in rearranged) {
            val value = when {
                char.isDigit() -> char - '0'
                char in 'A'..'Z' -> char - 'A' + 10
                else -> return -1
            }
            remainder = if (value < 10) {
                (remainder * 10 + value) % 97
            } else {
                (remainder * 100 + value) % 97
            }
        }
        return remainder
    }

    fun luhn(digits: String): Boolean {
        if (digits.any { !it.isDigit() }) return false
        var sum = 0
        var double = false
        for (index in digits.indices.reversed()) {
            var value = digits[index] - '0'
            if (double) {
                value *= 2
                if (value > 9) value -= 9
            }
            sum += value
            double = !double
        }
        return sum % 10 == 0
    }

    /** ISO 7064 Mod 11,10 für die deutsche Steuer-Identifikationsnummer. */
    fun deTaxIdValid(digits: String): Boolean {
        if (digits.length != 11 || digits.any { !it.isDigit() }) return false
        var product = 10
        for (index in 0 until 10) {
            var sum = ((digits[index] - '0') + product) % 10
            if (sum == 0) sum = 10
            product = (sum * 2) % 11
        }
        val check = 11 - product
        val expected = if (check == 10) 0 else check
        return expected == (digits[10] - '0')
    }

    fun mask(value: String): String {
        if (value.length <= 6) return "•".repeat(value.length)
        return value.take(2) + "•".repeat((value.length - 4).coerceAtMost(48)) + value.takeLast(2)
    }

    private fun collect(
        text: String,
        regex: Regex,
        kind: PiiKind,
        out: MutableList<PiiMatch>,
        validate: (String) -> Boolean
    ) {
        regex.findAll(text).forEach { match ->
            val raw = match.value.trim()
            if (raw.isNotEmpty() && validate(raw)) {
                out.add(PiiMatch(kind, raw, mask(raw), match.range.first, match.range.last + 1))
            }
        }
    }

    /** Bei Überlappungen gewinnt der längere Treffer (z. B. IBAN vor Telefonnummer). */
    private fun dropOverlaps(matches: List<PiiMatch>): List<PiiMatch> {
        val sorted = matches.sortedWith(compareByDescending<PiiMatch> { it.end - it.start }.thenBy { it.start })
        val accepted = mutableListOf<PiiMatch>()
        for (candidate in sorted) {
            val overlaps = accepted.any { existing ->
                candidate.start < existing.end && candidate.end > existing.start
            }
            if (!overlaps) accepted.add(candidate)
        }
        return accepted.sortedBy { it.start }
    }
}
