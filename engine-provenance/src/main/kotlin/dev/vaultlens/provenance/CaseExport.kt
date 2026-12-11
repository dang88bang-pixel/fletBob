package dev.vaultlens.provenance

import dev.vaultlens.model.AuditEntry
import dev.vaultlens.model.CaseRecord
import dev.vaultlens.model.EvidenceItem
import dev.vaultlens.model.Finding
import dev.vaultlens.model.Json

/**
 * Exporte für die Übergabe an externe Werkzeuge.
 *
 * CASE/UCO: strukturierte JSON-LD-Zusammenfassung mit den verwendeten
 * UCO-Typen (Bundle, File, ObservableObject). Es ist bewusst eine
 * Zusammenfassung und keine vollständige Ontologie-Instanziierung.
 *
 * STIX 2.1: gültiges Bundle mit `file`-Objekten inklusive Hashes.
 */
object CaseExport {

    fun caseUcoJson(
        case: CaseRecord,
        evidence: List<EvidenceItem>,
        findings: List<Finding>,
        auditTailHash: String,
        ed25519PublicKeyBase64: String
    ): String = Json.build {
        str("@context", "https://ontology.unifiedcyberontology.org/uco/core/1.3.0/context.jsonld")
        str("@type", "uco-core:Bundle")
        str("caseId", case.caseId)
        str("title", case.title)
        str("policyProfile", case.policyProfile.name)
        str("createdUtc", case.createdUtc)
        str("updatedUtc", case.updatedUtc)
        str("auditTailHash", auditTailHash)
        str("signingKey", ed25519PublicKeyBase64)
        array("objects") {
            evidence.forEach { item ->
                obj {
                    str("@type", "uco-observable:File")
                    str("@id", "kb:file-${item.itemId}")
                    str("name", item.originalName)
                    num("sizeInBytes", item.sizeBytes)
                    str("sha256", item.sha256Hex)
                    str("sourceKind", item.sourceKind.name)
                    str("detectedMime", item.detectedMime)
                    str("acquiredUtc", item.acquiredUtc)
                }
            }
            findings.forEach { finding ->
                obj {
                    str("@type", "uco-analysis:Finding")
                    str("@id", "kb:finding-${finding.findingId}")
                    str("itemId", finding.itemId)
                    str("engine", finding.engine.name)
                    str("severity", finding.severity.name)
                    str("summary", finding.summary)
                    str("sensitive", finding.sensitive.toString())
                    str("createdUtc", finding.createdAtUtc)
                }
            }
        }
    }

    fun stixBundle(
        case: CaseRecord,
        evidence: List<EvidenceItem>,
        createdAtUtc: String = java.time.Instant.now().toString()
    ): String = Json.build {
        str("type", "bundle")
        str("id", "bundle--${java.util.UUID.nameUUIDFromBytes(case.caseId.toByteArray())}")
        str("spec_version", "2.1")
        str("created", createdAtUtc)
        array("objects") {
            evidence.forEach { item ->
                obj {
                    str("type", "file")
                    str("id", "file--${java.util.UUID.nameUUIDFromBytes(item.sha256Hex.toByteArray())}")
                    str("spec_version", "2.1")
                    obj("hashes") { str("SHA-256", item.sha256Hex) }
                    str("name", item.originalName)
                    num("size", item.sizeBytes)
                }
            }
        }
    }

    fun auditJsonLines(entries: List<AuditEntry>): String =
        entries.joinToString("\n", postfix = "\n") { entry ->
            Json.build {
                str("seq", entry.seq.toString())
                str("timestamp_utc", entry.timestampUtc)
                str("action", entry.action)
                str("details", entry.details)
                str("prev_hash", entry.prevHash)
                str("entry_hash", entry.entryHash)
            }
        }

    fun manifest(
        case: CaseRecord,
        evidence: List<EvidenceItem>,
        findings: List<Finding>,
        auditTailHash: String,
        publicKeyBase64: String
    ): String = Json.build {
        str("manifest_version", "1.0")
        str("case_id", case.caseId)
        str("case_title", case.title)
        str("policy_profile", case.policyProfile.name)
        str("generated_utc", java.time.Instant.now().toString())
        str("audit_tail_hash", auditTailHash)
        str("public_key_ed25519", publicKeyBase64)
        num("evidence_count", evidence.size.toLong())
        num("finding_count", findings.size.toLong())
        array("evidence") {
            evidence.forEach { item ->
                obj {
                    str("item_id", item.itemId)
                    str("name", item.originalName)
                    str("sha256", item.sha256Hex)
                    num("size_bytes", item.sizeBytes)
                    str("source", item.sourceKind.name)
                }
            }
        }
        array("findings") {
            findings.forEach { finding ->
                obj {
                    str("finding_id", finding.findingId)
                    str("item_id", finding.itemId)
                    str("engine", finding.engine.name)
                    str("severity", finding.severity.name)
                    str("summary", finding.summary)
                }
            }
        }
    }
}
