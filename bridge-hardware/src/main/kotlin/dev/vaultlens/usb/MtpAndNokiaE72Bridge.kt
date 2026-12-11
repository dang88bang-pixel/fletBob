package dev.vaultlens.usb

import android.content.Context
import android.hardware.usb.UsbConstants
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbManager
import android.mtp.MtpConstants
import android.mtp.MtpDevice
import android.mtp.MtpObjectInfo
import java.io.File

enum class NokiaUsbMode {
    MASS_STORAGE_MSC,
    MEDIA_TRANSFER_MTP,
    PC_SUITE_CDC_ACM,
    UNKNOWN
}

data class NokiaDeviceDetection(
    val device: UsbDevice,
    val mode: NokiaUsbMode,
    val productName: String,
    val guidance: String
)

data class MtpItemSummary(
    val objectHandle: Int,
    val storageId: Int,
    val name: String,
    val path: String,
    val sizeBytes: Long,
    val format: Int,
    val dateModified: Long
)

/**
 * Strikte Read-Only-MTP-Brücke inklusive Nokia-E72-Moduserkennung (VID 0x0421).
 *
 * Es werden ausschließlich lesende MTP-Operationen verwendet:
 * `storageIds`, `getObjectHandles`, `getObjectInfo`, `importFile`.
 * `deleteObject` und `sendObject` kommen in dieser Klasse nicht vor.
 */
class MtpAndNokiaE72Bridge(private val context: Context) {

    companion object {
        const val NOKIA_VENDOR_ID = 0x0421

        /**
         * Standardpfade im Nokia-E72-Dateisystem (S60v3 FP2), die das E72-Profil
         * automatisch priorisiert.
         */
        val NOKIA_E72_PROFILE_PATHS = listOf(
            "Others", "Data", "Documents", "Images", "Mail2",
            "Backup/Backup.arc", "Private", "Sounds", "Videos"
        )
    }

    private val usbManager: UsbManager =
        context.getSystemService(Context.USB_SERVICE) as UsbManager

    fun detectNokiaDevices(): List<NokiaDeviceDetection> =
        usbManager.deviceList.values
            .filter { it.vendorId == NOKIA_VENDOR_ID }
            .map { device ->
                val mode = classifyMode(device)
                NokiaDeviceDetection(
                    device = device,
                    mode = mode,
                    productName = device.productName?.takeIf { it.isNotBlank() } ?: "Nokia / Symbian S60",
                    guidance = guidanceFor(mode, device)
                )
            }

    fun classifyMode(device: UsbDevice): NokiaUsbMode {
        for (index in 0 until device.interfaceCount) {
            val intf = device.getInterface(index)
            when (intf.interfaceClass) {
                UsbConstants.USB_CLASS_MASS_STORAGE -> return NokiaUsbMode.MASS_STORAGE_MSC
                UsbConstants.USB_CLASS_STILL_IMAGE -> return NokiaUsbMode.MEDIA_TRANSFER_MTP
                UsbConstants.USB_CLASS_COMM -> return NokiaUsbMode.PC_SUITE_CDC_ACM
            }
            if (intf.interfaceClass == UsbConstants.USB_CLASS_MISC &&
                intf.interfaceSubclass == 0x02 && intf.interfaceProtocol == 0x01
            ) {
                return NokiaUsbMode.MEDIA_TRANSFER_MTP
            }
        }
        return NokiaUsbMode.UNKNOWN
    }

    private fun guidanceFor(mode: NokiaUsbMode, device: UsbDevice): String = when (mode) {
        NokiaUsbMode.MASS_STORAGE_MSC ->
            "Massenspeicher-Modus: FAT32-microSD direkt über ReadOnlyUsbStorageBridge lesbar. " +
                "Für gelöschte Dateien Imaging-First oder Raw-Carving verwenden."
        NokiaUsbMode.MEDIA_TRANSFER_MTP ->
            "MTP-Modus: Read-Only-Extraktion über MtpAndNokiaE72Bridge verfügbar."
        NokiaUsbMode.PC_SUITE_CDC_ACM ->
            "PC-Suite/CDC-ACM-Modus: AT-Diagnose über NokiaCdcAtBridge möglich. " +
                "Für Dateizugriff am E72 auf 'Massenspeicher' oder 'Medientransfer' umschalten " +
                "oder ein vorhandenes .nbu-Backup importieren."
        NokiaUsbMode.UNKNOWN ->
            "Nokia-Gerät erkannt (PID=0x${device.productId.toString(16)}), USB-Modus nicht klassifizierbar."
    }

    fun hasPermission(device: UsbDevice): Boolean = usbManager.hasPermission(device)

    fun listObjectsReadOnly(device: UsbDevice, maxObjects: Int = 2000): List<MtpItemSummary> {
        require(hasPermission(device)) { "Keine USB-Berechtigung für MTP-Gerät." }
        val connection = usbManager.openDevice(device)
            ?: throw IllegalStateException("USB-Verbindung zu ${device.deviceName} fehlgeschlagen.")
        val mtp = MtpDevice(device)
        if (!mtp.open(connection)) {
            connection.close()
            throw IllegalStateException("MTP-Session konnte nicht geöffnet werden.")
        }
        try {
            val result = mutableListOf<MtpItemSummary>()
            val storageIds = mtp.storageIds ?: return emptyList()
            for (storageId in storageIds) {
                val handles = mtp.getObjectHandles(storageId, MtpConstants.FORMAT_ANY, 0) ?: continue
                for (handle in handles) {
                    if (result.size >= maxObjects) return result
                    val info: MtpObjectInfo = mtp.getObjectInfo(handle) ?: continue
                    result.add(
                        MtpItemSummary(
                            objectHandle = handle,
                            storageId = storageId,
                            name = info.name ?: "obj_$handle",
                            path = buildPath(mtp, handle, 6),
                            sizeBytes = if (info.compressedSize >= 0) info.compressedSize.toLong() else 0L,
                            format = info.format,
                            dateModified = info.dateModified
                        )
                    )
                }
            }
            return result
        } finally {
            mtp.close()
        }
    }

    fun copyObjectReadOnly(device: UsbDevice, objectHandle: Int, destination: File): Boolean {
        require(hasPermission(device)) { "Keine USB-Berechtigung für MTP-Gerät." }
        destination.parentFile?.mkdirs()
        val connection = usbManager.openDevice(device) ?: return false
        val mtp = MtpDevice(device)
        if (!mtp.open(connection)) {
            connection.close()
            return false
        }
        return try {
            mtp.importFile(objectHandle, destination.absolutePath)
        } finally {
            mtp.close()
        }
    }

    /**
     * MTP liefert keine echten Pfade; der Name wird über die Elternkette rekonstruiert
     * (nur Anzeige/Zuordnung, kein Dateisystempfad).
     */
    private fun buildPath(mtp: MtpDevice, handle: Int, maxDepth: Int): String {
        val segments = ArrayDeque<String>()
        var current = handle
        var depth = 0
        while (depth < maxDepth) {
            val info = mtp.getObjectInfo(current) ?: break
            segments.addFirst(info.name ?: "obj_$current")
            val parent = info.parent
            if (parent == 0 || parent == -1) break
            current = parent
            depth++
        }
        return "/" + segments.joinToString("/")
    }
}
