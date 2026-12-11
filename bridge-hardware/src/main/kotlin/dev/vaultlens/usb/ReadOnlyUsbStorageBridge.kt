package dev.vaultlens.usb

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbManager
import android.os.Build
import me.jahnen.libaums.core.UsbMassStorageDevice
import me.jahnen.libaums.core.driver.BlockDeviceDriver
import me.jahnen.libaums.core.fs.FileSystem
import me.jahnen.libaums.core.fs.UsbFile
import me.jahnen.libaums.core.fs.UsbFileStreamFactory
import java.io.File
import java.io.FileOutputStream
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.util.concurrent.atomic.AtomicLong

/**
 * Dekorator um [BlockDeviceDriver], der jeden Schreibzugriff auf Block-Ebene
 * verweigert und protokolliert.
 *
 * Wichtig für die Beweismittel-Dokumentation: libaums' eigenes Dateisystem
 * schreibt über seine interne Referenz auf den Treiber, nicht über diesen
 * Dekorator. VaultLens ruft deshalb grundsätzlich keine schreibenden
 * FileSystem-APIs auf. Der Dekorator sichert zusätzlich alle Roh-Sektorzugriffe
 * (Imaging, Carving) ab, die VaultLens selbst ausführt.
 */
class ReadOnlyBlockDeviceDriver(
    private val delegate: BlockDeviceDriver
) : BlockDeviceDriver {

    companion object {
        val blockedWriteAttempts = AtomicLong(0)
    }

    override val blockSize: Int
        get() = delegate.blockSize

    override fun init() = delegate.init()

    override fun read(deviceOffset: Long, dest: ByteBuffer) = delegate.read(deviceOffset, dest)

    override fun write(deviceOffset: Long, src: ByteBuffer) {
        blockedWriteAttempts.incrementAndGet()
        throw UnsupportedOperationException(
            "VaultLens Read-Only-Blocker: Schreibzugriff bei Offset $deviceOffset verweigert."
        )
    }

    fun readSectors(offset: Long, length: Int): ByteArray {
        require(length % blockSize == 0) { "Länge muss ein Vielfaches der Blockgröße sein." }
        val out = ByteArray(length)
        val buffer = ByteBuffer.allocate(blockSize)
        var position = 0
        while (position < length) {
            buffer.clear()
            read(offset + position, buffer)
            buffer.flip()
            buffer.get(out, position, blockSize)
            position += blockSize
        }
        return out
    }
}

data class UsbVolumeSummary(
    val deviceName: String,
    val vendorId: Int,
    val productId: Int,
    val volumeLabel: String,
    val capacityBytes: Long,
    val freeSpaceBytes: Long,
    val usedBytes: Long,
    val writeProtectedBySoftware: Boolean = true,
    val limitationNote: String =
        "App-seitiger Read-Only-Schutz. Ersetzt bei physischem Anschluss keinen Hardware-Write-Blocker " +
            "gegen Kernel-Auto-Mounts – für kritische Medien Imaging-First verwenden."
)

data class UsbFileEntry(
    val path: String,
    val name: String,
    val isDirectory: Boolean,
    val length: Long,
    val lastModified: Long
)

sealed interface UsbInspectionResult {
    data class Success(
        val summary: UsbVolumeSummary,
        val entries: List<UsbFileEntry>,
        val truncated: Boolean
    ) : UsbInspectionResult

    data class Failure(val reason: String, val safFallbackRecommended: Boolean) : UsbInspectionResult
}

/**
 * Read-Only-Zugriff auf USB-Massenspeicher über libaums 0.10.0.
 *
 * Kein Schreibpfad: es werden ausschließlich `listFiles`, `search` und
 * lesende Streams verwendet. Bei exFAT/NTFS, SCSI-Timeouts oder sehr großen
 * FAT32-Verzeichnissen empfiehlt die Brücke den SAF-Fallback
 * ([SafFallbackBridge]).
 */
class ReadOnlyUsbStorageBridge(private val context: Context) {

    companion object {
        const val ACTION_USB_PERMISSION = "dev.vaultlens.USB_PERMISSION"
    }

    private val usbManager: UsbManager =
        context.getSystemService(Context.USB_SERVICE) as UsbManager

    fun discoverMassStorageDevices(): List<UsbMassStorageDevice> =
        UsbMassStorageDevice.getMassStorageDevices(context).toList()

    fun hasPermission(device: UsbDevice): Boolean = usbManager.hasPermission(device)

    fun requestPermission(device: UsbDevice) {
        val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        } else {
            PendingIntent.FLAG_UPDATE_CURRENT
        }
        val intent = Intent(ACTION_USB_PERMISSION).setPackage(context.packageName)
        val pendingIntent = PendingIntent.getBroadcast(context, device.deviceId, intent, flags)
        usbManager.requestPermission(device, pendingIntent)
    }

    fun inspectReadOnly(device: UsbMassStorageDevice, maxFiles: Int = 2000): UsbInspectionResult {
        if (!hasPermission(device.usbDevice)) {
            return UsbInspectionResult.Failure("USB-Berechtigung fehlt für ${device.usbDevice.deviceName}.", false)
        }
        return try {
            device.init()
            val partition = device.partitions.firstOrNull()
                ?: return UsbInspectionResult.Failure(
                    "Keine lesbare Partition gefunden (exFAT/NTFS/SCSI-Timeout?).",
                    safFallbackRecommended = true
                )
            val fs: FileSystem = partition.fileSystem
            if (partition.fileSystem.volumeLabel.isNullOrBlank() && partition.fileSystem.capacity <= 0) {
                return UsbInspectionResult.Failure(
                    "Dateisystem nicht auswertbar – SAF-Fallback verwenden.",
                    safFallbackRecommended = true
                )
            }

            val entries = mutableListOf<UsbFileEntry>()
            var truncated = false
            walk(fs.rootDirectory, "/", entries, maxFiles) { truncated = true }

            val capacity = fs.capacity
            val free = fs.freeSpace
            UsbInspectionResult.Success(
                summary = UsbVolumeSummary(
                    deviceName = device.usbDevice.deviceName,
                    vendorId = device.usbDevice.vendorId,
                    productId = device.usbDevice.productId,
                    volumeLabel = fs.volumeLabel?.ifBlank { "UNBENANNT" } ?: "UNBENANNT",
                    capacityBytes = capacity,
                    freeSpaceBytes = free,
                    usedBytes = (capacity - free).coerceAtLeast(0L)
                ),
                entries = entries,
                truncated = truncated
            )
        } catch (io: java.io.IOException) {
            UsbInspectionResult.Failure(
                "SCSI/Block-Fehler: ${io.message ?: io.javaClass.simpleName}",
                safFallbackRecommended = true
            )
        } catch (t: Throwable) {
            UsbInspectionResult.Failure(
                "libaums-Fehler: ${t.message ?: t.javaClass.simpleName}",
                safFallbackRecommended = true
            )
        } finally {
            runCatching { device.close() }
        }
    }

    /**
     * Liest Rohsektoren über den [ReadOnlyBlockDeviceDriver]. Damit laufen alle
     * Imaging-/Carving-Zugriffe durch denselben Write-Blocker wie die Dateizugriffe.
     */
    fun readRawSectors(device: UsbMassStorageDevice, offset: Long, length: Int): ByteArray {
        require(hasPermission(device.usbDevice)) { "USB-Berechtigung fehlt." }
        require(length > 0 && length % 512 == 0) { "Länge muss ein positives Vielfaches von 512 sein." }
        device.init()
        try {
            return ReadOnlyBlockDeviceDriver(device.blockDevice).readSectors(offset, length)
        } finally {
            runCatching { device.close() }
        }
    }

    /**
     * Kopiert eine Datei strikt lesend in den App-Tresor und liefert den SHA-256.
     * Die Quelldatei wird ausschließlich über einen lesenden Stream geöffnet.
     */
    fun copyFileReadOnly(
        device: UsbMassStorageDevice,
        usbPath: String,
        destinationFile: File
    ): String {
        require(hasPermission(device.usbDevice)) { "USB-Berechtigung fehlt." }
        device.init()
        try {
            val fs = device.partitions.firstOrNull()?.fileSystem
                ?: throw IllegalStateException("Kein Dateisystem gefunden (SAF-Fallback nötig).")
            val normalized = usbPath.trimStart('/')
            val source = fs.rootDirectory.search(normalized)
                ?: throw NoSuchElementException("Datei auf USB-Medium nicht gefunden: $usbPath")
            require(!source.isDirectory) { "Pfad ist ein Verzeichnis: $usbPath" }
            require(source.length <= MAX_SINGLE_COPY_BYTES) {
                "Datei überschreitet das Einzelkopie-Limit (${MAX_SINGLE_COPY_BYTES} Byte). Imaging-First nutzen."
            }

            destinationFile.parentFile?.mkdirs()
            val digest = MessageDigest.getInstance("SHA-256")
            UsbFileStreamFactory.createBufferedInputStream(source, fs).use { input ->
                FileOutputStream(destinationFile).use { output ->
                    val buffer = ByteArray(32 * 1024)
                    while (true) {
                        val read = input.read(buffer)
                        if (read <= 0) break
                        digest.update(buffer, 0, read)
                        output.write(buffer, 0, read)
                    }
                }
            }
            return digest.digest().joinToString("") { "%02x".format(it) }
        } finally {
            runCatching { device.close() }
        }
    }

    private fun walk(
        dir: UsbFile,
        prefix: String,
        out: MutableList<UsbFileEntry>,
        maxFiles: Int,
        onTruncated: () -> Unit
    ) {
        if (out.size >= maxFiles) {
            onTruncated()
            return
        }
        val children = runCatching { dir.listFiles() }.getOrElse {
            // Große FAT32-Verzeichnisse können den libaums-Puffer sprengen.
            onTruncated()
            return
        }
        for (child in children) {
            if (out.size >= maxFiles) {
                onTruncated()
                break
            }
            val fullPath = if (prefix == "/") "/${child.name}" else "$prefix/${child.name}"
            out.add(
                UsbFileEntry(
                    path = fullPath,
                    name = child.name,
                    isDirectory = child.isDirectory,
                    length = if (child.isDirectory) 0L else child.length,
                    lastModified = child.lastModified()
                )
            )
            if (child.isDirectory) {
                walk(child, fullPath, out, maxFiles, onTruncated)
            }
        }
    }

    private companion object {
        const val MAX_SINGLE_COPY_BYTES = 4L * 1024L * 1024L * 1024L
    }
}
