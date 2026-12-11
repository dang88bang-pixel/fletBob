package dev.vaultlens.adb

import java.io.Closeable
import java.io.EOFException
import java.io.InputStream
import java.io.OutputStream

interface AdbTransport : Closeable {
    fun write(bytes: ByteArray)
    fun readFully(length: Int): ByteArray
}

class StreamAdbTransport(
    private val input: InputStream,
    private val output: OutputStream
) : AdbTransport {
    override fun write(bytes: ByteArray) {
        output.write(bytes)
        output.flush()
    }

    override fun readFully(length: Int): ByteArray {
        val out = ByteArray(length)
        var offset = 0
        while (offset < length) {
            val read = input.read(out, offset, length - offset)
            if (read < 0) throw EOFException("ADB-Stream endete bei $offset/$length Byte.")
            offset += read
        }
        return out
    }

    override fun close() {
        runCatching { input.close() }
        runCatching { output.close() }
    }
}

/**
 * ADB-Client-Protokoll (CNXN/AUTH/OPEN/WRTE) auf einem abstrakten Transport.
 *
 * Der Client authentifiziert sich mit dem persistenten 2048-Bit-RSA-Schlüssel.
 * Im Forensik-Modus werden ausschließlich Befehle der [ReadOnlyAdbPolicy]
 * ausgeführt; die Shell-Verbindung wird nach jedem Befehl geschlossen.
 */
class AdbSession(
    private val transport: AdbTransport,
    private val keyStore: AdbKeyStore,
    private val banner: String = "vaultlens"
) {

    private var connected = false

    fun connect() {
        if (connected) return
        send(
            AdbPacket(
                AdbConstants.A_CNXN,
                AdbConstants.VERSION,
                AdbConstants.MAX_DATA,
                "host::$banner\u0000".toByteArray(Charsets.UTF_8)
            )
        )

        var attempts = 0
        while (attempts < 5) {
            val packet = read()
            when (packet.command) {
                AdbConstants.A_CNXN -> {
                    connected = true
                    return
                }
                AdbConstants.A_AUTH -> {
                    when (packet.arg0) {
                        AdbConstants.AUTH_TOKEN, AdbConstants.AUTH_SIGNATURE -> {
                            send(
                                AdbPacket(
                                    AdbConstants.A_AUTH,
                                    AdbConstants.AUTH_SIGNATURE,
                                    0,
                                    keyStore.signAuthToken(packet.payload)
                                )
                            )
                        }
                        AdbConstants.AUTH_RSAPUBLICKEY -> {
                            send(
                                AdbPacket(
                                    AdbConstants.A_AUTH,
                                    AdbConstants.AUTH_RSAPUBLICKEY,
                                    0,
                                    keyStore.publicKeyPayload()
                                )
                            )
                        }
                        else -> throw IllegalStateException("Unbekannter AUTH-Typ ${packet.arg0}.")
                    }
                    attempts++
                }
                else -> throw IllegalStateException(
                    "Unerwartete ADB-Antwort 0x${packet.command.toString(16)} im Handshake."
                )
            }
        }
        throw IllegalStateException("ADB-Authentifizierung nach $attempts Versuchen abgebrochen.")
    }

    fun executeShell(command: String, writeBlockerActive: Boolean = true): String {
        val safe = ReadOnlyAdbPolicy.validateShellCommand(command, writeBlockerActive)
        connect()

        val localId = 1
        send(AdbPacket(AdbConstants.A_OPEN, localId, 0, "shell:$safe\u0000".toByteArray(Charsets.UTF_8)))

        val output = StringBuilder()
        var remoteId = 0

        while (true) {
            val packet = read()
            when (packet.command) {
                AdbConstants.A_OKAY -> remoteId = packet.arg0
                AdbConstants.A_WRTE -> {
                    output.append(String(packet.payload, Charsets.UTF_8))
                    send(AdbPacket(AdbConstants.A_OKAY, localId, packet.arg0))
                }
                AdbConstants.A_CLSE -> {
                    send(AdbPacket(AdbConstants.A_CLSE, localId, if (remoteId != 0) remoteId else packet.arg0))
                    return output.toString()
                }
                else -> throw IllegalStateException(
                    "Unerwartetes ADB-Paket 0x${packet.command.toString(16)} beim Shell-Stream."
                )
            }
        }
    }

    private fun send(packet: AdbPacket) {
        transport.write(packet.headerBytes())
        if (packet.payload.isNotEmpty()) transport.write(packet.payload)
    }

    private fun read(): AdbPacket {
        val header = transport.readFully(AdbConstants.HEADER_SIZE)
        val parsed = AdbPacket.parseHeader(header)
        val payload = if (parsed.dataLength > 0) transport.readFully(parsed.dataLength) else ByteArray(0)
        return AdbPacket(parsed.command, parsed.arg0, parsed.arg1, payload)
    }
}
