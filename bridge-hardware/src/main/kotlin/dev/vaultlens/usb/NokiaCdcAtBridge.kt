package dev.vaultlens.usb

import android.content.Context
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbManager
import com.hoho.android.usbserial.driver.CdcAcmSerialDriver
import com.hoho.android.usbserial.driver.UsbSerialDriver
import com.hoho.android.usbserial.driver.UsbSerialPort

/**
 * Allowlist für AT-Befehle im Forensik-Modus.
 *
 * Nur lesende Identifikations- und Statusbefehle. Alles andere – insbesondere
 * schreibende Profile (`AT+CPBW`, `AT+CMGW`) oder Entsperrcodes – wird verweigert.
 */
object ReadOnlyAtCommandPolicy {

    private val ALLOWED = setOf(
        "AT", "ATI", "AT+CGMI", "AT+CGMM", "AT+CGMR", "AT+CGSN", "AT+CBC", "AT+CSQ"
    )

    fun validate(command: String): String {
        val trimmed = command.trim().uppercase()
        require(trimmed.isNotEmpty()) { "Leerer AT-Befehl." }
        if (trimmed.any { it == '\r' || it == '\n' }) {
            throw SecurityException("AT-Befehl enthält Zeilenumbrüche (Injection).")
        }
        if (trimmed !in ALLOWED) {
            throw SecurityException(
                "Read-Only-AT erlaubt nur: ${ALLOWED.joinToString(", ")}. Verweigert: '$command'"
            )
        }
        return trimmed
    }
}

data class AtResponse(
    val command: String,
    val rawResponse: String
)

/**
 * CDC-ACM-Brücke für Nokia-Geräte im PC-Suite-Modus (USB-Klasse 0x02).
 * Rein lesende AT-Diagnose; es werden keine Telefonbuch- oder SMS-Schreibbefehle
 * gesendet.
 */
class NokiaCdcAtBridge(private val context: Context) {

    companion object {
        const val NOKIA_VENDOR_ID = 0x0421
        private const val BAUD_RATE = 115_200
        private const val TIMEOUT_MS = 2_000
    }

    private val usbManager: UsbManager =
        context.getSystemService(Context.USB_SERVICE) as UsbManager

    fun findCdcDevices(): List<UsbDevice> =
        usbManager.deviceList.values.filter { device ->
            device.vendorId == NOKIA_VENDOR_ID && (0 until device.interfaceCount).any { i ->
                device.getInterface(i).interfaceClass == android.hardware.usb.UsbConstants.USB_CLASS_COMM
            }
        }

    fun runDiagnostics(device: UsbDevice): List<AtResponse> {
        require(usbManager.hasPermission(device)) { "Keine USB-Berechtigung für ${device.deviceName}." }
        val commands = listOf("AT", "ATI", "AT+CGMI", "AT+CGMM", "AT+CGMR", "AT+CGSN", "AT+CBC", "AT+CSQ")
        return execute(device, commands)
    }

    fun execute(device: UsbDevice, commands: List<String>): List<AtResponse> {
        require(usbManager.hasPermission(device)) { "Keine USB-Berechtigung für ${device.deviceName}." }
        val validated = commands.map(ReadOnlyAtCommandPolicy::validate)
        val connection = usbManager.openDevice(device)
            ?: throw IllegalStateException("USB-Gerät konnte nicht geöffnet werden.")

        val driver: UsbSerialDriver = runCatching { CdcAcmSerialDriver(device) }
            .getOrElse { error ->
                connection.close()
                throw IllegalStateException("CDC-ACM-Treiber konnte nicht erzeugt werden: ${error.message}", error)
            }
        val port: UsbSerialPort = driver.ports.firstOrNull()
            ?: run {
                connection.close()
                throw IllegalStateException("Gerät stellt keinen seriellen Port bereit.")
            }

        val results = mutableListOf<AtResponse>()
        try {
            port.open(connection)
            port.setParameters(BAUD_RATE, 8, UsbSerialPort.STOPBITS_1, UsbSerialPort.PARITY_NONE)
            port.dtr = true
            port.rts = true
            for (command in validated) {
                port.write("$command\r".toByteArray(Charsets.US_ASCII), TIMEOUT_MS)
                val response = readResponse(port)
                results.add(AtResponse(command, response))
            }
        } finally {
            runCatching { port.close() }
            connection.close()
        }
        return results
    }

    private fun readResponse(port: UsbSerialPort): String {
        val buffer = ByteArray(256)
        val builder = StringBuilder()
        val deadline = System.currentTimeMillis() + TIMEOUT_MS
        while (System.currentTimeMillis() < deadline) {
            val read = port.read(buffer, 250)
            if (read > 0) {
                builder.append(String(buffer, 0, read, Charsets.US_ASCII))
                if (builder.contains("OK") || builder.contains("ERROR")) break
            }
        }
        return builder.toString().trim()
    }
}
