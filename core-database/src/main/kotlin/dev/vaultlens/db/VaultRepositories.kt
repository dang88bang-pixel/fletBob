package dev.vaultlens.db

import android.content.ContentValues
import dev.vaultlens.model.AuditEntry
import dev.vaultlens.model.AuditChain
import dev.vaultlens.model.CaseRecord
import dev.vaultlens.model.EvidenceItem
import dev.vaultlens.model.Finding
import dev.vaultlens.model.PolicyProfile
import dev.vaultlens.model.ProvenanceProof
import dev.vaultlens.model.RedactionJob
import dev.vaultlens.model.Severity
import dev.vaultlens.model.SourceKind
import dev.vaultlens.model.FindingEngine
import java.time.Instant

class CaseRepository(private val database: VaultDatabase) {

    fun insert(case: CaseRecord) = database.transaction { db ->
        val values = ContentValues().apply {
            put("case_id", case.caseId)
            put("title", case.title)
            put("policy_profile", case.policyProfile.name)
            put("created_utc", case.createdUtc)
            put("updated_utc", case.updatedUtc)
            put("notes_enc", case.notes)
        }
        db.insertOrThrow("cases", null, values)
    }

    fun list(): List<CaseRecord> = database.query("SELECT * FROM cases ORDER BY created_utc DESC").map { row ->
        CaseRecord(
            caseId = row.getValue("case_id")!!,
            title = row.getValue("title")!!,
            policyProfile = PolicyProfile.valueOf(row.getValue("policy_profile")!!),
            createdUtc = row.getValue("created_utc")!!,
            updatedUtc = row.getValue("updated_utc")!!,
            notes = row["notes_enc"]
        )
    }

    fun delete(caseId: String) = database.transaction { db ->
        db.delete("cases", "case_id = ?", arrayOf(caseId))
    }
}

class EvidenceRepository(private val database: VaultDatabase) {

    fun insert(item: EvidenceItem) = database.transaction { db ->
        val values = ContentValues().apply {
            put("item_id", item.itemId)
            put("case_id", item.caseId)
            put("source_kind", item.sourceKind.name)
            put("original_name", item.originalName)
            put("size_bytes", item.sizeBytes)
            put("sha256_hex", item.sha256Hex)
            put("detected_mime", item.detectedMime)
            put("extension_mismatch", if (item.extensionMismatch) 1 else 0)
            put("polyglot_flag", if (item.polyglotFlag) 1 else 0)
            put("shannon_entropy", item.shannonEntropy)
            put("vault_rel_path", item.vaultRelPath)
            put("acquired_utc", item.acquiredUtc)
        }
        db.insertOrThrow("evidence_items", null, values)
    }

    fun listForCase(caseId: String): List<EvidenceItem> =
        database.query("SELECT * FROM evidence_items WHERE case_id = ? ORDER BY acquired_utc DESC", arrayOf(caseId))
            .map { row ->
                EvidenceItem(
                    itemId = row.getValue("item_id")!!,
                    caseId = row.getValue("case_id")!!,
                    sourceKind = SourceKind.valueOf(row.getValue("source_kind")!!),
                    originalName = row.getValue("original_name")!!,
                    sizeBytes = row.getValue("size_bytes")?.toLongOrNull() ?: 0L,
                    sha256Hex = row.getValue("sha256_hex")!!,
                    detectedMime = row.getValue("detected_mime")!!,
                    extensionMismatch = row["extension_mismatch"] == "1",
                    polyglotFlag = row["polyglot_flag"] == "1",
                    shannonEntropy = row["shannon_entropy"]?.toDoubleOrNull() ?: 0.0,
                    vaultRelPath = row["vault_rel_path"],
                    acquiredUtc = row.getValue("acquired_utc")!!
                )
            }
}

class FindingRepository(private val database: VaultDatabase) {

    fun insert(finding: Finding) = database.transaction { db ->
        val values = ContentValues().apply {
            put("finding_id", finding.findingId)
            put("item_id", finding.itemId)
            put("engine", finding.engine.name)
            put("severity", finding.severity.name)
            put("summary", finding.summary)
            put("masked_preview", finding.maskedPreview)
            put("sensitive_flag", if (finding.sensitive) 1 else 0)
            put("created_utc", finding.createdAtUtc)
        }
        db.insertOrThrow("analysis_findings", null, values)
    }

    fun insertAll(findings: List<Finding>) = database.transaction { db ->
        findings.forEach { finding ->
            val values = ContentValues().apply {
                put("finding_id", finding.findingId)
                put("item_id", finding.itemId)
                put("engine", finding.engine.name)
                put("severity", finding.severity.name)
                put("summary", finding.summary)
                put("masked_preview", finding.maskedPreview)
                put("sensitive_flag", if (finding.sensitive) 1 else 0)
                put("created_utc", finding.createdAtUtc)
            }
            db.insertOrThrow("analysis_findings", null, values)
        }
    }

    fun listForItem(itemId: String): List<Finding> =
        database.query("SELECT * FROM analysis_findings WHERE item_id = ? ORDER BY created_utc", arrayOf(itemId))
            .map { row ->
                Finding(
                    findingId = row.getValue("finding_id")!!,
                    itemId = row.getValue("item_id")!!,
                    engine = FindingEngine.valueOf(row.getValue("engine")!!),
                    severity = Severity.valueOf(row.getValue("severity")!!),
                    summary = row.getValue("summary")!!,
                    maskedPreview = row["masked_preview"],
                    sensitive = row["sensitive_flag"] == "1",
                    createdAtUtc = row.getValue("created_utc")!!
                )
            }
}

class RedactionRepository(private val database: VaultDatabase) {
    fun insert(job: RedactionJob) = database.transaction { db ->
        val values = ContentValues().apply {
            put("job_id", job.jobId)
            put("source_item_id", job.sourceItemId)
            put("output_name", job.outputName)
            put("output_sha256", job.outputSha256)
            put("dpi", job.dpi)
            put("regions_json", job.regionsJson)
            put("neg_check_pass", if (job.negativeCheckPassed) 1 else 0)
            put("created_utc", job.createdAtUtc)
        }
        db.insertOrThrow("redaction_jobs", null, values)
    }
}

class ProvenanceRepository(private val database: VaultDatabase) {
    fun insert(proof: ProvenanceProof) = database.transaction { db ->
        val values = ContentValues().apply {
            put("proof_id", proof.proofId)
            put("case_id", proof.caseId)
            put("target_sha256", proof.targetSha256)
            put("ed25519_sig_b64", proof.ed25519SignatureBase64)
            put("case_uco_json", proof.caseUcoJson)
            put("created_utc", proof.createdAtUtc)
        }
        db.insertOrThrow("provenance_proofs", null, values)
    }
}

/**
 * Persistente Audit-Kette: die Hash-Berechnung bleibt in [AuditChain],
 * die Datenbank speichert die Einträge unverändert.
 */
class AuditRepository(private val database: VaultDatabase) {

    fun append(action: String, details: String): AuditEntry {
        val entries = load()
        val verification = AuditChain.verifyChain(entries)
        check(verification.valid) {
            "Audit-Kette ist beschädigt (Seq ${verification.firstBrokenSeq}): ${verification.reason}"
        }
        val prev = entries.lastOrNull()?.entryHash ?: AuditChain.GENESIS
        val seq = (entries.lastOrNull()?.seq ?: 0L) + 1
        val timestamp = Instant.now().toString()
        val hash = AuditChain.computeHash(seq, timestamp, action, details, prev)
        val entry = AuditEntry(seq, timestamp, action, details, prev, hash)

        database.transaction { db ->
            val values = ContentValues().apply {
                put("seq", entry.seq)
                put("timestamp_utc", entry.timestampUtc)
                put("action", entry.action)
                put("details", entry.details)
                put("prev_hash", entry.prevHash)
                put("entry_hash", entry.entryHash)
            }
            db.insertOrThrow("audit_chain", null, values)
        }
        return entry
    }

    fun load(): List<AuditEntry> =
        database.query("SELECT * FROM audit_chain ORDER BY seq ASC").map { row ->
            AuditEntry(
                seq = row.getValue("seq")!!.toLong(),
                timestampUtc = row.getValue("timestamp_utc")!!,
                action = row.getValue("action")!!,
                details = row.getValue("details")!!,
                prevHash = row.getValue("prev_hash")!!,
                entryHash = row.getValue("entry_hash")!!
            )
        }

    fun verify(): dev.vaultlens.model.AuditVerification = AuditChain.verifyChain(load())

    fun jsonLines(): String = load().joinToString("\n", postfix = "\n") { entry ->
        dev.vaultlens.model.Json.build {
            str("seq", entry.seq.toString())
            str("timestamp_utc", entry.timestampUtc)
            str("action", entry.action)
            str("details", entry.details)
            str("prev_hash", entry.prevHash)
            str("entry_hash", entry.entryHash)
        }
    }
}
