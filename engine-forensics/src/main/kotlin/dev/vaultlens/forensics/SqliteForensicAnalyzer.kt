package dev.vaultlens.forensics

import android.database.sqlite.SQLiteDatabase
import dev.vaultlens.model.Sha256
import java.io.File
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets

data class SqliteTableSummary(
    val name: String,
    val rowCount: Long,
    val createSql: String
)

data class WalSummary(
    val present: Boolean,
    val validHeader: Boolean,
    val pageSize: Int,
    val frameCount: Int,
    val committedFrames: Int,
    val checkpointSequence: Long
)

data class SqliteForensicReport(
    val isValidSqliteHeader: Boolean,
    val sha256: String,
    val pageSize: Int,
    val pageCount: Int,
    val textEncoding: String,
    val schemaVersion: Int,
    val freelistTrunkPage: Int,
    val freelistPageCount: Int,
    val integrityCheck: String,
    val wal: WalSummary,
    val tables: List<SqliteTableSummary>,
    val triggers: List<String>,
    val freelistRecoveredStrings: List<String>,
    val walRecoveredStrings: List<String>,
    val notes: List<String>
)

/**
 * Read-Only-SQLite-Forensik auf einer isolierten Arbeitskopie.
 *
 * Das Original wird niemals geöffnet, sondern byteweise kopiert (inklusive
 * `-wal`/`-shm`). Analysiert werden Header, Schema, Integrity, Freelist-Seiten
 * und die WAL-Frames. Freelist- und WAL-Strings sind Carving-Ergebnisse und
 * werden als solche gekennzeichnet – keine Rekonstruktion von Datensätzen.
 */
class SqliteForensicAnalyzer(private val scratchDir: File) {

    companion object {
        private val SQLITE_MAGIC = "SQLite format 3\u0000".toByteArray(StandardCharsets.US_ASCII)
        private const val MIN_PAGE_SIZE = 512
        private const val MAX_PAGE_SIZE = 65536
    }

    fun analyzeReadOnly(sourceDb: File): SqliteForensicReport {
        require(sourceDb.isFile) { "SQLite-Datei fehlt: ${sourceDb.absolutePath}" }
        val workDir = File(scratchDir, "sqlite_ro_${System.nanoTime()}").apply { mkdirs() }
        try {
            val copy = File(workDir, sourceDb.name)
            sourceDb.copyTo(copy, overwrite = true)
            val walSource = File(sourceDb.parentFile, "${sourceDb.name}-wal")
            val shmSource = File(sourceDb.parentFile, "${sourceDb.name}-shm")
            val walCopy = File(workDir, "${sourceDb.name}-wal")
            if (walSource.isFile && walSource.length() > 0) walSource.copyTo(walCopy, overwrite = true)
            if (shmSource.isFile) shmSource.copyTo(File(workDir, shmSource.name), overwrite = true)

            val header = readHeader(copy)
            val magicOk = header.size >= 100 && header.copyOfRange(0, 16).contentEquals(SQLITE_MAGIC)
            if (!magicOk) {
                return SqliteForensicReport(
                    isValidSqliteHeader = false,
                    sha256 = Sha256.ofFile(sourceDb),
                    pageSize = 0,
                    pageCount = 0,
                    textEncoding = "unbekannt",
                    schemaVersion = 0,
                    freelistTrunkPage = 0,
                    freelistPageCount = 0,
                    integrityCheck = "KEIN gültiger SQLite-Header",
                    wal = WalSummary(walCopy.isFile, false, 0, 0, 0, 0),
                    tables = emptyList(),
                    triggers = emptyList(),
                    freelistRecoveredStrings = emptyList(),
                    walRecoveredStrings = emptyList(),
                    notes = listOf("Datei beginnt nicht mit 'SQLite format 3'.")
                )
            }

            val buffer = ByteBuffer.wrap(header).order(ByteOrder.BIG_ENDIAN)
            val rawPageSize = buffer.getShort(16).toInt() and 0xFFFF
            val pageSize = if (rawPageSize == 1) MAX_PAGE_SIZE else rawPageSize
            val pageCount = buffer.getInt(28)
            val freelistTrunk = buffer.getInt(32)
            val freelistPages = buffer.getInt(36)
            val schemaVersion = buffer.getInt(40)
            val encodingCode = buffer.getInt(56)
            val encodingName = when (encodingCode) {
                1 -> "UTF-8"
                2 -> "UTF-16le"
                3 -> "UTF-16be"
                else -> "code_$encodingCode"
            }

            val tables = mutableListOf<SqliteTableSummary>()
            val triggers = mutableListOf<String>()
            var integrity = "nicht geprüft"
            val notes = mutableListOf<String>()

            SQLiteDatabase.openDatabase(copy.absolutePath, null, SQLiteDatabase.OPEN_READONLY).use { db ->
                db.rawQuery("PRAGMA integrity_check", null).use { cursor ->
                    if (cursor.moveToFirst()) integrity = cursor.getString(0) ?: "unbekannt"
                }
                db.rawQuery(
                    "SELECT type, name, sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name",
                    null
                ).use { cursor ->
                    while (cursor.moveToNext()) {
                        val type = cursor.getString(0) ?: continue
                        val name = cursor.getString(1) ?: continue
                        val sql = cursor.getString(2) ?: ""
                        if (type == "table") {
                            val escaped = name.replace("\"", "\"\"")
                            val rows = runCatching {
                                db.rawQuery("SELECT COUNT(*) FROM \"$escaped\"", null).use { counter ->
                                    if (counter.moveToFirst()) counter.getLong(0) else -1L
                                }
                            }.getOrDefault(-1L)
                            tables.add(SqliteTableSummary(name, rows, sql))
                        } else if (type == "trigger") {
                            triggers.add("$name: $sql")
                        }
                    }
                }
            }

            if (pageSize !in MIN_PAGE_SIZE..MAX_PAGE_SIZE) {
                notes.add("Unplausible Seitengröße $pageSize – Header könnte beschädigt sein.")
            }

            val freelistStrings = carveFreelist(copy, pageSize, freelistTrunk, freelistPages)
            val wal = analyzeWal(walCopy, pageSize)
            val walStrings = if (wal.present && wal.validHeader) extractWalStrings(walCopy, pageSize, wal.frameCount) else emptyList()

            if (freelistPages > 0) {
                notes.add("$freelistPages Freelist-Seite(n) vorhanden; Strings daraus sind Carving-Hinweise.")
            }
            if (wal.present) {
                notes.add("WAL vorhanden: ${wal.frameCount} Frames, ${wal.committedFrames} Commit(s).")
            }
            if (encodingName != "UTF-8") {
                notes.add("Textkodierung $encodingName – Strings werden als Latin-1/UTF-8-Rohdaten interpretiert.")
            }

            return SqliteForensicReport(
                isValidSqliteHeader = true,
                sha256 = Sha256.ofFile(sourceDb),
                pageSize = pageSize,
                pageCount = pageCount,
                textEncoding = encodingName,
                schemaVersion = schemaVersion,
                freelistTrunkPage = freelistTrunk,
                freelistPageCount = freelistPages,
                integrityCheck = integrity,
                wal = wal,
                tables = tables,
                triggers = triggers,
                freelistRecoveredStrings = freelistStrings,
                walRecoveredStrings = walStrings,
                notes = notes
            )
        } finally {
            workDir.deleteRecursively()
        }
    }

    private fun readHeader(file: File): ByteArray {
        val header = ByteArray(100)
        RandomAccessFile(file, "r").use { raf ->
            if (raf.length() >= 100) raf.readFully(header)
        }
        return header
    }

    private fun carveFreelist(dbFile: File, pageSize: Int, trunkPage: Int, freelistPages: Int): List<String> {
        if (trunkPage <= 0 || freelistPages <= 0 || pageSize < MIN_PAGE_SIZE) return emptyList()
        val found = LinkedHashSet<String>()
        val fileLength = dbFile.length()
        RandomAccessFile(dbFile, "r").use { raf ->
            var trunk = trunkPage
            var visited = 0
            val pageBuffer = ByteBuffer.allocate(pageSize)
            while (trunk > 0 && visited < minOf(freelistPages, 128) && found.size < 400) {
                val offset = (trunk.toLong() - 1L) * pageSize
                if (offset < 0 || offset + pageSize > fileLength) break
                raf.seek(offset)
                pageBuffer.clear()
                if (raf.read(pageBuffer.array()) < 8) break
                val page = pageBuffer.array()
                found.addAll(extractPrintableStrings(page, 6, 60))

                val header = ByteBuffer.wrap(page).order(ByteOrder.BIG_ENDIAN)
                val nextTrunk = header.getInt(0)
                val leafCount = header.getInt(4).coerceIn(0, (pageSize - 8) / 4)
                for (index in 0 until minOf(leafCount, 32)) {
                    val leaf = header.getInt(8 + index * 4)
                    val leafOffset = (leaf.toLong() - 1L) * pageSize
                    if (leaf > 0 && leafOffset >= 0 && leafOffset + pageSize <= fileLength) {
                        val leafBytes = ByteArray(pageSize)
                        raf.seek(leafOffset)
                        if (raf.read(leafBytes) > 0) {
                            found.addAll(extractPrintableStrings(leafBytes, 6, 30))
                        }
                    }
                }
                trunk = nextTrunk
                visited++
            }
        }
        return found.take(400)
    }

    private fun analyzeWal(wal: File, pageSize: Int): WalSummary {
        if (!wal.isFile || wal.length() < 32) return WalSummary(false, false, 0, 0, 0, 0)
        val header = ByteArray(32)
        RandomAccessFile(wal, "r").use { raf -> raf.readFully(header) }
        val buffer = ByteBuffer.wrap(header).order(ByteOrder.BIG_ENDIAN)
        val magic = buffer.getInt(0)
        val validMagic = magic == 0x377f0682 || magic == 0x377f0683
        val walPageSize = buffer.getInt(8)
        val checkpoint = buffer.getInt(12)
        if (!validMagic || walPageSize !in MIN_PAGE_SIZE..MAX_PAGE_SIZE) {
            return WalSummary(true, false, walPageSize, 0, 0, checkpoint.toLong() and 0xFFFFFFFFL)
        }
        val frameSize = 24 + walPageSize
        val frames = ((wal.length() - 32) / frameSize).toInt()
        var committed = 0
        RandomAccessFile(wal, "r").use { raf ->
            raf.seek(32)
            repeat(frames) { index ->
                raf.seek(32L + index.toLong() * frameSize + 4)
                val dbSizeAfterCommit = raf.readInt()
                if (dbSizeAfterCommit != 0) committed++
            }
        }
        return WalSummary(
            present = true,
            validHeader = true,
            pageSize = walPageSize,
            frameCount = frames,
            committedFrames = committed,
            checkpointSequence = checkpoint.toLong() and 0xFFFFFFFFL
        )
    }

    private fun extractWalStrings(wal: File, pageSize: Int, frames: Int): List<String> {
        if (frames <= 0) return emptyList()
        val found = LinkedHashSet<String>()
        val frameSize = 24 + pageSize
        val limit = minOf(frames, 2000)
        RandomAccessFile(wal, "r").use { raf ->
            for (index in 0 until limit) {
                if (found.size >= 300) break
                val offset = 32L + index.toLong() * frameSize + 24
                if (offset + pageSize > wal.length()) break
                val page = ByteArray(pageSize)
                raf.seek(offset)
                if (raf.read(page) <= 0) break
                found.addAll(extractPrintableStrings(page, 8, 40))
            }
        }
        return found.take(300)
    }

    private fun extractPrintableStrings(bytes: ByteArray, minLength: Int, maxItems: Int): List<String> {
        val out = LinkedHashSet<String>()
        val current = StringBuilder()
        for (byte in bytes) {
            val value = byte.toInt() and 0xFF
            if (value in 32..126) {
                current.append(value.toChar())
            } else {
                if (current.length >= minLength) {
                    out.add(current.toString().trim())
                    if (out.size >= maxItems) return out.toList()
                }
                current.setLength(0)
            }
        }
        if (current.length >= minLength && out.size < maxItems) out.add(current.toString().trim())
        return out.filter { it.length >= minLength }
    }
}
