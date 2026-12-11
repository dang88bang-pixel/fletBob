package dev.vaultlens

import dev.vaultlens.db.AuditRepository
import dev.vaultlens.db.CaseRepository
import dev.vaultlens.db.EvidenceRepository
import dev.vaultlens.db.FindingRepository
import dev.vaultlens.db.ProvenanceRepository
import dev.vaultlens.db.RedactionRepository
import dev.vaultlens.db.VaultDatabase
import dev.vaultlens.model.AuditEntry
import java.util.Arrays

/**
 * Prozessweiter Tresorzustand.
 *
 * Der Master-Key existiert nur, solange der Tresor entsperrt ist. Beim Sperren
 * werden Datenbank und Schlüsselpuffer geschlossen bzw. genullt.
 */
object VaultSession {

    @Volatile
    private var masterKey: ByteArray? = null

    @Volatile
    var database: VaultDatabase? = null
        private set

    val isUnlocked: Boolean get() = database != null

    fun unlock(key: ByteArray, vaultDatabase: VaultDatabase) {
        require(key.size == 32) { "Master-Key muss 32 Byte groß sein." }
        lock()
        masterKey = key.copyOf()
        database = vaultDatabase
    }

    fun lock() {
        runCatching { database?.close() }
        database = null
        masterKey?.let { Arrays.fill(it, 0.toByte()) }
        masterKey = null
    }

    fun requireDatabase(): VaultDatabase =
        database ?: throw IllegalStateException("Tresor ist gesperrt.")

    fun cases(): CaseRepository = CaseRepository(requireDatabase())
    fun evidence(): EvidenceRepository = EvidenceRepository(requireDatabase())
    fun findings(): FindingRepository = FindingRepository(requireDatabase())
    fun redactions(): RedactionRepository = RedactionRepository(requireDatabase())
    fun provenance(): ProvenanceRepository = ProvenanceRepository(requireDatabase())
    fun audit(): AuditRepository = AuditRepository(requireDatabase())

    fun appendAudit(action: String, details: String): AuditEntry = audit().append(action, details)
}
