package dev.vaultlens.forensics

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.util.ArrayDeque

/**
 * Minimaler, aber vollständiger Compound-File-Binary-Parser (OLE2 / MS-CFB).
 *
 * Unterstützt Header-Validierung, DIFAT, FAT-Ketten, Directory-Ketten sowie
 * große und kleine Streams (Mini-FAT). Streaminhalte werden nur auf Anforderung
 * gelesen und sind größenbegrenzt.
 */
class CfbReader(private val bytes: ByteArray) {

    companion object {
        const val TYPE_EMPTY = 0
        const val TYPE_STORAGE = 1
        const val TYPE_STREAM = 2
        const val TYPE_ROOT = 5
        const val FREE_SECTOR = -1
        const val END_OF_CHAIN = -2
        const val MAX_STREAM_BYTES = 32 * 1024 * 1024
        private val MAGIC = byteArrayOf(
            0xD0.toByte(), 0xCF.toByte(), 0x11, 0xE0.toByte(),
            0xA1.toByte(), 0xB1.toByte(), 0x1A, 0xE1.toByte()
        )
    }

    data class Entry(
        val name: String,
        val type: Int,
        val startSector: Int,
        val size: Int,
        val level: Int
    )

    private val sectorShift: Int
    private val miniSectorShift: Int
    private val sectorSize: Int
    private val miniSectorSize: Int
    private val miniCutoff: Int
    private val fatSectorIds: IntArray
    private val miniFatSectorIds: IntArray
    private val firstDirectorySector: Int

    private val fat: IntArray
    private val miniFat: IntArray
    private val entries: List<Entry>

    init {
        require(bytes.size >= 512) { "CFB-Datei zu kurz." }
        require(bytes.copyOfRange(0, 8).contentEquals(MAGIC)) { "Keine OLE2/CFB-Signatur." }
        val header = ByteBuffer.wrap(bytes, 0, 512).order(ByteOrder.LITTLE_ENDIAN)
        sectorShift = header.getShort(30).toInt() and 0xFFFF
        miniSectorShift = header.getShort(32).toInt() and 0xFFFF
        require(sectorShift in 9..12) { "Unplausibler SectorShift: $sectorShift" }
        sectorSize = 1 shl sectorShift
        miniSectorSize = 1 shl (miniSectorShift.coerceIn(3, 12))
        miniCutoff = header.getInt(56).let { if (it <= 0) 4096 else it }
        firstDirectorySector = header.getInt(48)

        val fatSectorCount = header.getInt(44)
        val difatSectorCount = header.getInt(72)
        val firstDifatSector = header.getInt(68)

        val fatIds = ArrayList<Int>(fatSectorCount.coerceAtLeast(0))
        for (index in 0 until 109) {
            val sector = header.getInt(76 + index * 4)
            if (sector >= 0) fatIds.add(sector)
        }
        var difatSector = firstDifatSector
        var difatVisited = 0
        while (difatSector >= 0 && difatVisited < difatSectorCount.coerceAtMost(4096)) {
            val offset = sectorOffset(difatSector)
            if (offset < 0 || offset + sectorSize > bytes.size) break
            val perSector = sectorSize / 4 - 1
            val sectorBuffer = ByteBuffer.wrap(bytes, offset, sectorSize).order(ByteOrder.LITTLE_ENDIAN)
            for (index in 0 until perSector) {
                val id = sectorBuffer.getInt(index * 4)
                if (id >= 0) fatIds.add(id)
            }
            difatSector = sectorBuffer.getInt(perSector * 4)
            difatVisited++
        }
        fatSectorIds = fatIds.toIntArray()

        val fatEntries = ArrayList<Int>(fatSectorIds.size * (sectorSize / 4))
        for (sectorId in fatSectorIds) {
            val offset = sectorOffset(sectorId)
            if (offset < 0 || offset + sectorSize > bytes.size) continue
            val buffer = ByteBuffer.wrap(bytes, offset, sectorSize).order(ByteOrder.LITTLE_ENDIAN)
            repeat(sectorSize / 4) { fatEntries.add(buffer.getInt(it * 4)) }
        }
        fat = fatEntries.toIntArray()

        val miniFatSectorCount = header.getInt(64)
        val firstMiniFatSector = header.getInt(60)
        val miniFatIds = ArrayList<Int>()
        var miniSector = firstMiniFatSector
        var guard = 0
        while (miniSector >= 0 && guard < miniFatSectorCount.coerceAtMost(4096)) {
            miniFatIds.add(miniSector)
            miniSector = nextSector(miniSector)
            guard++
        }
        miniFatSectorIds = miniFatIds.toIntArray()

        val miniFatEntries = ArrayList<Int>(miniFatSectorIds.size * (sectorSize / 4))
        for (sectorId in miniFatSectorIds) {
            val offset = sectorOffset(sectorId)
            if (offset < 0 || offset + sectorSize > bytes.size) continue
            val buffer = ByteBuffer.wrap(bytes, offset, sectorSize).order(ByteOrder.LITTLE_ENDIAN)
            repeat(sectorSize / 4) { miniFatEntries.add(buffer.getInt(it * 4)) }
        }
        miniFat = miniFatEntries.toIntArray()

        entries = readDirectoryEntries()
    }

    fun isValid(): Boolean = entries.any { it.type == TYPE_ROOT }

    fun streams(): List<Entry> = entries.filter { it.type == TYPE_STREAM }

    fun hasStream(name: String): Boolean = entries.any {
        it.type == TYPE_STREAM && it.name.equals(name, ignoreCase = true)
    }

    fun findStream(name: String): Entry? = entries.firstOrNull {
        it.type == TYPE_STREAM && it.name.equals(name, ignoreCase = true)
    }

    fun readStream(name: String): ByteArray? {
        val entry = findStream(name) ?: return null
        return readStream(entry)
    }

    fun readStream(entry: Entry): ByteArray? {
        if (entry.type != TYPE_STREAM) return null
        val size = entry.size
        if (size <= 0 || size > MAX_STREAM_BYTES) return null
        return if (size < miniCutoff) readMiniStream(entry.startSector, size) else readRegularStream(entry.startSector, size)
    }

    private fun readRegularStream(startSector: Int, size: Int): ByteArray {
        val out = ByteArray(size)
        var sector = startSector
        var written = 0
        var guard = 0
        while (sector >= 0 && written < size && guard < size / sectorSize + 16) {
            val offset = sectorOffset(sector)
            if (offset < 0 || offset + sectorSize > bytes.size) break
            val chunk = minOf(sectorSize, size - written)
            System.arraycopy(bytes, offset, out, written, chunk)
            written += chunk
            sector = nextSector(sector)
            guard++
        }
        return if (written == size) out else out.copyOf(written)
    }

    private fun readMiniStream(startMiniSector: Int, size: Int): ByteArray {
        val root = entries.firstOrNull { it.type == TYPE_ROOT } ?: return ByteArray(0)
        val miniStream = readRegularStream(root.startSector, root.size)
        if (miniStream.isEmpty()) return ByteArray(0)
        val out = ByteArray(size)
        var mini = startMiniSector
        var written = 0
        var guard = 0
        while (mini >= 0 && written < size && guard < size / miniSectorSize + 16) {
            val offset = mini * miniSectorSize
            if (offset < 0 || offset + miniSectorSize > miniStream.size) break
            val chunk = minOf(miniSectorSize, size - written)
            System.arraycopy(miniStream, offset, out, written, chunk)
            written += chunk
            mini = if (mini < miniFat.size) miniFat[mini] else END_OF_CHAIN
            guard++
        }
        return if (written == size) out else out.copyOf(written)
    }

    private fun readDirectoryEntries(): List<Entry> {
        val directoryBytes = readDirectoryChain()
        if (directoryBytes.isEmpty()) return emptyList()
        val result = ArrayList<Entry>()
        var offset = 0
        while (offset + 128 <= directoryBytes.size) {
            val buffer = ByteBuffer.wrap(directoryBytes, offset, 128).order(ByteOrder.LITTLE_ENDIAN)
            val nameLength = buffer.getShort(64).toInt() and 0xFFFF
            val type = buffer.get(66).toInt() and 0xFF
            val startSector = buffer.getInt(116)
            val size = buffer.getInt(120)
            if (nameLength in 2..64 && type in 1..5) {
                val nameBytes = ByteArray(nameLength - 2)
                System.arraycopy(directoryBytes, offset, nameBytes, 0, nameBytes.size)
                val name = String(nameBytes, StandardCharsets.UTF_16LE).trim { it < ' ' }
                if (name.isNotEmpty()) {
                    result.add(Entry(name, type, startSector, if (size < 0) 0 else size, 0))
                }
            }
            offset += 128
        }
        return result
    }

    private fun readDirectoryChain(): ByteArray {
        val chunks = ArrayList<ByteArray>()
        var sector = firstDirectorySector
        var guard = 0
        while (sector >= 0 && guard < 8192) {
            val offset = sectorOffset(sector)
            if (offset < 0 || offset + sectorSize > bytes.size) break
            chunks.add(bytes.copyOfRange(offset, offset + sectorSize))
            sector = nextSector(sector)
            guard++
        }
        val total = chunks.sumOf { it.size }
        val out = ByteArray(total)
        var position = 0
        for (chunk in chunks) {
            System.arraycopy(chunk, 0, out, position, chunk.size)
            position += chunk.size
        }
        return out
    }

    private fun nextSector(sector: Int): Int = if (sector >= 0 && sector < fat.size) fat[sector] else END_OF_CHAIN

    private fun sectorOffset(sector: Int): Int = (sector.toLong() + 1L).times(sectorSize.toLong()).toInt()
}
