package dev.vaultlens.model

import java.io.File
import java.io.RandomAccessFile

/**
 * Dauerhafte, append-only Audit-Ablage im JSONL-Format.
 *
 * Jeder Datensatz wird mit `fd.sync()` persistiert, bevor die App ihn als
 * geschrieben betrachtet. Beim Laden wird die Hash-Kette vollständig geprüft;
 * eine manipulierte Datei wird nicht stillschweigend akzeptiert.
 */
class AuditLogStore(private val file: File, private val seed: String = AuditChain.GENESIS) {

    data class LoadResult(
        val entries: List<AuditEntry>,
        val verification: AuditVerification
    )

    fun append(action: String, details: String, timestampUtc: String = java.time.Instant.now().toString()): AuditEntry {
        val existing = load().entries
        val prevHash = existing.lastOrNull()?.entryHash ?: seed
        val seq = (existing.lastOrNull()?.seq ?: 0L) + 1L
        val hash = AuditChain.computeHash(seq, timestampUtc, action, details, prevHash)
        val entry = AuditEntry(seq, timestampUtc, action, details, prevHash, hash)

        file.parentFile?.mkdirs()
        RandomAccessFile(file, "rw").use { raf ->
            raf.seek(raf.length())
            raf.write(toLine(entry).toByteArray(Charsets.UTF_8))
            raf.write('\n'.code)
            raf.fd.sync()
        }
        return entry
    }

    fun load(): LoadResult {
        if (!file.exists()) return LoadResult(emptyList(), AuditVerification(valid = true, checkedEntries = 0))
        val entries = mutableListOf<AuditEntry>()
        file.forEachLine(Charsets.UTF_8) { rawLine ->
            if (rawLine.isNotBlank()) {
                FlatJson.parseObject(rawLine)?.let { obj ->
                    val seq = obj["seq"]?.toLongOrNull()
                    val ts = obj["timestamp_utc"]
                    val action = obj["action"]
                    val details = obj["details"]
                    val prev = obj["prev_hash"]
                    val hash = obj["entry_hash"]
                    if (seq != null && ts != null && action != null && details != null && prev != null && hash != null) {
                        entries.add(AuditEntry(seq, ts, action, details, prev, hash))
                    }
                }
            }
        }
        return LoadResult(entries, AuditChain.verifyChain(entries, seed))
    }

    /** Repariert nichts und löscht nichts – liefert nur die geprüfte Kette. */
    fun verifiedChain(): AuditChain {
        val chain = AuditChain(seed)
        load().entries.forEach { chain.append(it.action, it.details, it.timestampUtc) }
        return chain
    }

    private fun toLine(entry: AuditEntry): String = Json.build {
        str("seq", entry.seq.toString())
        str("timestamp_utc", entry.timestampUtc)
        str("action", entry.action)
        str("details", entry.details)
        str("prev_hash", entry.prevHash)
        str("entry_hash", entry.entryHash)
    }
}
