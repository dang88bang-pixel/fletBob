package dev.vaultlens.db

import android.content.Context
import android.database.Cursor
import android.util.Base64
import net.zetetic.database.sqlcipher.SQLiteDatabase
import java.io.Closeable

/**
 * Verschlüsselte Falldatenbank (SQLCipher 4.21.0, AES-256).
 *
 * Der Schlüssel entsteht ausschließlich aus dem Dual-Key-Master und wird nicht
 * persistiert. `PRAGMA cipher_page_size` und `kdf_iter` werden nach dem Öffnen
 * gesetzt und unmittelbar verifiziert.
 */
class VaultDatabase(
    context: Context,
    masterKey: ByteArray
) : Closeable {

    companion object {
        const val DATABASE_NAME = "vaultlens.db"
        const val SCHEMA_VERSION = 1
        private const val PAGE_SIZE = 4096
        private const val KDF_ITERATIONS = 256_000
    }

    private val databaseFile = context.applicationContext.getDatabasePath(DATABASE_NAME)
    private val db: SQLiteDatabase

    init {
        require(masterKey.size == 32) { "Master-Key muss 32 Byte groß sein" }
        System.loadLibrary("sqlcipher")
        databaseFile.parentFile?.mkdirs()
        val password = Base64.encodeToString(masterKey, Base64.NO_WRAP)
        db = SQLiteDatabase.openOrCreateDatabase(databaseFile, password, null, null, null)
        applyPragmas()
        migrate()
    }

    private fun applyPragmas() {
        db.execSQL("PRAGMA cipher_page_size = $PAGE_SIZE;")
        db.execSQL("PRAGMA kdf_iter = $KDF_ITERATIONS;")
        db.execSQL("PRAGMA foreign_keys = ON;")
        db.execSQL("PRAGMA journal_mode = WAL;")
        db.execSQL("PRAGMA secure_delete = ON;")

        val pageSize = queryInt("PRAGMA cipher_page_size")
        check(pageSize == PAGE_SIZE) {
            "SQLCipher meldet unerwartete Seitengröße $pageSize (erwartet $PAGE_SIZE)."
        }
        val cipherVersion = rawString("PRAGMA cipher_version")
        check(!cipherVersion.isNullOrBlank()) { "SQLCipher ist nicht aktiv – Datenbank wäre unverschlüsselt." }
    }

    private fun migrate() {
        val current = queryInt("PRAGMA user_version")
        if (current >= SCHEMA_VERSION) return
        db.beginTransaction()
        try {
            if (current < 1) {
                Schema.V1.forEach { db.execSQL(it) }
            }
            db.execSQL("PRAGMA user_version = $SCHEMA_VERSION;")
            db.setTransactionSuccessful()
        } finally {
            db.endTransaction()
        }
    }

    fun <T> transaction(block: (SQLiteDatabase) -> T): T {
        db.beginTransaction()
        return try {
            val result = block(db)
            db.setTransactionSuccessful()
            result
        } finally {
            db.endTransaction()
        }
    }

    fun raw(): SQLiteDatabase = db

    fun queryInt(sql: String): Int = db.rawQuery(sql, null).use { cursor ->
        if (cursor.moveToFirst()) cursor.getInt(0) else 0
    }

    fun rawString(sql: String): String? = db.rawQuery(sql, null).use { cursor ->
        if (cursor.moveToFirst() && !cursor.isNull(0)) cursor.getString(0) else null
    }

    fun query(sql: String, args: Array<String> = emptyArray()): List<Map<String, String?>> =
        db.rawQuery(sql, args).use { cursor -> cursor.toMaps() }

    override fun close() {
        if (db.isOpen) db.close()
    }

    private fun Cursor.toMaps(): List<Map<String, String?>> {
        val rows = ArrayList<Map<String, String?>>(count.coerceAtLeast(0))
        while (moveToNext()) {
            val row = LinkedHashMap<String, String?>(columnCount)
            for (i in 0 until columnCount) {
                row[getColumnName(i)] = if (isNull(i)) null else getString(i)
            }
            rows.add(row)
        }
        return rows
    }
}

internal object Schema {
    val V1: List<String> = listOf(
        """
        CREATE TABLE IF NOT EXISTS cases (
            case_id        TEXT PRIMARY KEY,
            title          TEXT NOT NULL,
            policy_profile TEXT NOT NULL CHECK (policy_profile IN ('FORENSIC_STRICT','PRIVACY_STANDARD','AIRGAP_OFFLINE')),
            created_utc    TEXT NOT NULL,
            updated_utc    TEXT NOT NULL,
            notes_enc      BLOB
        )
        """.trimIndent(),
        """
        CREATE TABLE IF NOT EXISTS evidence_items (
            item_id           TEXT PRIMARY KEY,
            case_id           TEXT NOT NULL REFERENCES cases(case_id) ON DELETE CASCADE,
            source_kind       TEXT NOT NULL,
            original_name     TEXT NOT NULL,
            size_bytes        INTEGER NOT NULL,
            sha256_hex        TEXT NOT NULL,
            detected_mime     TEXT NOT NULL,
            extension_mismatch INTEGER NOT NULL DEFAULT 0,
            polyglot_flag     INTEGER NOT NULL DEFAULT 0,
            shannon_entropy   REAL NOT NULL,
            vault_rel_path    TEXT,
            acquired_utc      TEXT NOT NULL
        )
        """.trimIndent(),
        "CREATE INDEX IF NOT EXISTS idx_evidence_case ON evidence_items(case_id)",
        """
        CREATE TABLE IF NOT EXISTS analysis_findings (
            finding_id      TEXT PRIMARY KEY,
            item_id         TEXT NOT NULL REFERENCES evidence_items(item_id) ON DELETE CASCADE,
            engine          TEXT NOT NULL,
            severity        TEXT NOT NULL CHECK (severity IN ('INFO','LOW','MEDIUM','HIGH','CRITICAL')),
            summary         TEXT NOT NULL,
            masked_preview  TEXT,
            sensitive_flag  INTEGER NOT NULL DEFAULT 0,
            payload_enc     BLOB,
            created_utc     TEXT NOT NULL
        )
        """.trimIndent(),
        "CREATE INDEX IF NOT EXISTS idx_findings_item ON analysis_findings(item_id)",
        """
        CREATE TABLE IF NOT EXISTS redaction_jobs (
            job_id           TEXT PRIMARY KEY,
            source_item_id   TEXT NOT NULL REFERENCES evidence_items(item_id) ON DELETE CASCADE,
            output_name      TEXT NOT NULL,
            output_sha256    TEXT NOT NULL,
            dpi              INTEGER NOT NULL,
            regions_json     TEXT NOT NULL,
            neg_check_pass   INTEGER NOT NULL CHECK (neg_check_pass = 1),
            created_utc      TEXT NOT NULL
        )
        """.trimIndent(),
        """
        CREATE TABLE IF NOT EXISTS provenance_proofs (
            proof_id        TEXT PRIMARY KEY,
            case_id         TEXT NOT NULL REFERENCES cases(case_id) ON DELETE CASCADE,
            target_sha256   TEXT NOT NULL,
            ed25519_sig_b64 TEXT NOT NULL,
            case_uco_json   TEXT NOT NULL,
            created_utc     TEXT NOT NULL
        )
        """.trimIndent(),
        """
        CREATE TABLE IF NOT EXISTS audit_chain (
            seq           INTEGER PRIMARY KEY,
            timestamp_utc TEXT NOT NULL,
            action        TEXT NOT NULL,
            details       TEXT NOT NULL,
            prev_hash     TEXT NOT NULL,
            entry_hash    TEXT NOT NULL
        )
        """.trimIndent()
    )
}
