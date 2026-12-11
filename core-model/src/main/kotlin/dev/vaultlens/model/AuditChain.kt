package dev.vaultlens.model

import java.time.Instant

data class AuditEntry(
    val seq: Long,
    val timestampUtc: String,
    val action: String,
    val details: String,
    val prevHash: String,
    val entryHash: String
)

data class AuditVerification(
    val valid: Boolean,
    val checkedEntries: Int,
    val firstBrokenSeq: Long? = null,
    val reason: String? = null
)

/**
 * Append-only Audit-Kette: jeder Eintrag bindet den Hash des Vorgängers ein.
 * Eine nachträgliche Änderung, ein Löschen oder ein Umsortieren ist damit erkennbar.
 *
 * Die kanonische Kodierung arbeitet mit Längenpräfixen, damit Feldinhalte
 * (z. B. `details = "a|b"`) die Hash-Berechnung nicht mehrdeutig machen können.
 */
class AuditChain(seed: String = GENESIS) {

    companion object {
        const val GENESIS: String = "0000000000000000000000000000000000000000000000000000000000000000"

        fun canonical(seq: Long, timestampUtc: String, action: String, details: String, prevHash: String): String {
            fun field(value: String): String = "${value.toByteArray(Charsets.UTF_8).size}:$value"
            return buildString {
                append(seq)
                append('|').append(field(timestampUtc))
                append('|').append(field(action))
                append('|').append(field(details))
                append('|').append(field(prevHash))
            }
        }

        fun computeHash(seq: Long, timestampUtc: String, action: String, details: String, prevHash: String): String =
            Sha256.hex(canonical(seq, timestampUtc, action, details, prevHash))

        fun verifyChain(entries: List<AuditEntry>, seed: String = GENESIS): AuditVerification {
            var expectedPrev = seed
            var expectedSeq = 1L
            for (entry in entries) {
                if (entry.seq != expectedSeq) {
                    return AuditVerification(
                        valid = false,
                        checkedEntries = entries.size,
                        firstBrokenSeq = entry.seq,
                        reason = "Sequenzlücke: erwartet $expectedSeq, gefunden ${entry.seq}"
                    )
                }
                if (entry.prevHash != expectedPrev) {
                    return AuditVerification(
                        valid = false,
                        checkedEntries = entries.size,
                        firstBrokenSeq = entry.seq,
                        reason = "prevHash passt nicht zum Vorgänger"
                    )
                }
                val recomputed = computeHash(entry.seq, entry.timestampUtc, entry.action, entry.details, entry.prevHash)
                if (recomputed != entry.entryHash) {
                    return AuditVerification(
                        valid = false,
                        checkedEntries = entries.size,
                        firstBrokenSeq = entry.seq,
                        reason = "entryHash wurde nachträglich verändert"
                    )
                }
                expectedPrev = entry.entryHash
                expectedSeq++
            }
            return AuditVerification(valid = true, checkedEntries = entries.size)
        }
    }

    private val entries = mutableListOf<AuditEntry>()
    private var lastHash: String = seed
    private var nextSeq: Long = 1L

    init {
        require(seed.length == 64) { "Seed muss ein 64-stelliger SHA-256-Hex-Wert sein" }
    }

    @Synchronized
    fun append(action: String, details: String, timestampUtc: String = Instant.now().toString()): AuditEntry {
        require(action.isNotBlank()) { "Audit-Aktion darf nicht leer sein" }
        val prev = lastHash
        val hash = computeHash(nextSeq, timestampUtc, action, details, prev)
        val entry = AuditEntry(nextSeq, timestampUtc, action, details, prev, hash)
        entries.add(entry)
        lastHash = hash
        nextSeq++
        return entry
    }

    @Synchronized
    fun snapshot(): List<AuditEntry> = entries.toList()

    @Synchronized
    fun verify(seed: String = GENESIS): AuditVerification = verifyChain(entries, seed)

    /** JSONL-Export, eine Zeile pro Eintrag – direkt an CASE/UCO-Werkzeuge anschlussfähig. */
    @Synchronized
    fun toJsonLines(): String = entries.joinToString(separator = "\n", postfix = "\n") { entry ->
        Json.build {
            str("seq", entry.seq.toString())
            str("timestamp_utc", entry.timestampUtc)
            str("action", entry.action)
            str("details", entry.details)
            str("prev_hash", entry.prevHash)
            str("entry_hash", entry.entryHash)
        }
    }

    fun isEmpty(): Boolean = synchronized(this) { entries.isEmpty() }
}
