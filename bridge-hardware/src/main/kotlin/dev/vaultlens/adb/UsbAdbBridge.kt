package dev.vaultlens.adb

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.hardware.usb.UsbConstants
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbDeviceConnection
import android.hardware.usb.UsbEndpoint
import android.hardware.usb.UsbInterface
import android.hardware.usb.UsbManager
import android.os.Build

data class UsbAdbTarget(val device: UsbDevice, val adbInterface: UsbInterface)

/**
 * USB-OTG-ADB-Transport (Android-zu-Android).
 *
 * Interface-Erkennung: Klasse 0xFF, Subklasse 0x42, Protokoll 0x01 – das ist
 * die von AOSP definierte ADB-Interface-Signatur.
 */
class UsbAdbBridge(private val context: Context, private val keyStore: AdbKeyStore) {

    companion object {
        const val ACTION_USB_PERMISSION = "dev.vaultlens.ADB_USB_PERMISSION"
    }

    private val usbManager: UsbManager =
        context.getSystemService(Context.USB_SERVICE) as UsbManager

    fun discoverTargets(): List<UsbAdbTarget> {
        val targets = mutableListOf<UsbAdbTarget>()
        for (device in usbManager.deviceList.values) {
            for (index in 0 until device.interfaceCount) {
                val intf = device.getInterface(index)
                if (intf.interfaceClass == 0xFF &&
                    intf.interfaceSubclass == 0x42 &&
                    intf.interfaceProtocol == 0x01
                ) {
                    targets.add(UsbAdbTarget(device, intf))
                    break
                }
            }
        }
        return targets
    }

    fun hasPermission(device: UsbDevice): Boolean = usbManager.hasPermission(device)

    fun requestPermission(device: UsbDevice) {
        val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        } else {
            PendingIntent.FLAG_UPDATE_CURRENT
        }
        val intent = Intent(ACTION_USB_PERMISSION).setPackage(context.packageName)
        usbManager.requestPermission(device, PendingIntent.getBroadcast(context, device.deviceId, intent, flags))
    }

    fun executeReadOnlyShell(
        target: UsbAdbTarget,
        command: String,
        timeoutMs: Int = 10_000
    ): String {
        require(usbManager.hasPermission(target.device)) {
            "Keine USB-Berechtigung für ${target.device.deviceName}."
        }
        var endpointIn: UsbEndpoint? = null
        var endpointOut: UsbEndpoint? = null
        for (index in 0 until target.adbInterface.endpointCount) {
            val endpoint = target.adbInterface.getEndpoint(index)
            if (endpoint.type == UsbConstants.USB_ENDPOINT_XFER_BULK) {
                if (endpoint.direction == UsbConstants.USB_DIR_IN) endpointIn = endpoint
                else endpointOut = endpoint
            }
        }
        require(endpointIn != null && endpointOut != null) { "ADB-Bulk-Endpoints fehlen am Interface." }

        val connection = usbManager.openDevice(target.device)
            ?: throw IllegalStateException("USB-ADB-Gerät konnte nicht geöffnet werden.")
        check(connection.claimInterface(target.adbInterface, true)) {
            "ADB-Interface konnte nicht beansprucht werden (belegt?)."
        }

        val transport = UsbBulkTransport(connection, endpointIn, endpointOut, timeoutMs)
        try {
            // Keine Freigabe des Interfaces durch den Transport: der Aufrufer räumt auf.
            return AdbSession(transport, keyStore).executeShell(command)
        } finally {
            connection.releaseInterface(target.adbInterface)
            connection.close()
        }
    }

    private class UsbBulkTransport(
        private val connection: UsbDeviceConnection,
        private val endpointIn: UsbEndpoint,
        private val endpointOut: UsbEndpoint,
        private val timeoutMs: Int
    ) : AdbTransport {

        override fun write(bytes: ByteArray) {
            var offset = 0
            while (offset < bytes.size) {
                val written = connection.bulkTransfer(
                    endpointOut, bytes, offset, bytes.size - offset, timeoutMs
                )
                if (written <= 0) throw IllegalStateException("ADB-Bulk-Write fehlgeschlagen ($written).")
                offset += written
            }
        }

        override fun readFully(length: Int): ByteArray {
            val out = ByteArray(length)
            var offset = 0
            while (offset < length) {
                val read = connection.bulkTransfer(endpointIn, out, offset, length - offset, timeoutMs)
                if (read <= 0) throw IllegalStateException("ADB-Bulk-Read abgebrochen ($read).")
                offset += read
            }
            return out
        }

        override fun close() = Unit
    }
}
