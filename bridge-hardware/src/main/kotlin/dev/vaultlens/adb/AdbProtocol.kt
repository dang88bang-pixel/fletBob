package dev.vaultlens.adb

import java.io.File
import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.interfaces.RSAPublicKey
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import java.util.Base64

object AdbConstants {
    const val A_CNXN = 0x4E584E43
    const val A_AUTH = 0x48545541
    const val A_OPEN = 0x4E45504F
    const val A_OKAY = 0x59414B4F
    const val A_CLSE = 0x45534C43
    const val A_WRTE = 0x45545257

    const val AUTH_TOKEN = 1
    const val AUTH_SIGNATURE = 2
    const val AUTH_RSAPUBLICKEY = 3

    const val VERSION = 0x01000001
    const val MAX_DATA = 256 * 1024
    const val HEADER_SIZE = 24
}

data class AdbPacket(
    val command: Int,
    val arg0: Int,
    val arg1: Int,
    val payload: ByteArray = ByteArray(0)
) {
    fun headerBytes(): ByteArray {
        var checksum = 0
        for (byte in payload) checksum += byte.toInt() and 0xFF
        val magic = command xor -1
        return ByteBuffer.allocate(AdbConstants.HEADER_SIZE)
            .order(ByteOrder.LITTLE_ENDIAN)
            .putInt(command)
            .putInt(arg0)
            .putInt(arg1)
            .putInt(payload.size)
            .putInt(checksum)
            .putInt(magic)
            .array()
    }

    companion object {
        fun parseHeader(header: ByteArray): AdbPacketHeader {
            require(header.size == AdbConstants.HEADER_SIZE) { "Ungültiger ADB-Header (${header.size} Byte)" }
            val buffer = ByteBuffer.wrap(header).order(ByteOrder.LITTLE_ENDIAN)
            val command = buffer.int
            val arg0 = buffer.int
            val arg1 = buffer.int
            val dataLength = buffer.int
            val checksum = buffer.int
            val magic = buffer.int
            require((command xor -1) == magic) { "ADB-Magic-Mismatch (0x${command.toString(16)})" }
            require(dataLength in 0..AdbConstants.MAX_DATA) { "Unplausible ADB-Nutzlastlänge: $dataLength" }
            return AdbPacketHeader(command, arg0, arg1, dataLength, checksum)
        }
    }
}

data class AdbPacketHeader(
    val command: Int,
    val arg0: Int,
    val arg1: Int,
    val dataLength: Int,
    val checksum: Int
)

/**
 * Strikte Read-Only-Allowlist für ADB-Shell-Abfragen im Forensik-Modus.
 *
 * Erlaubt sind ausschließlich lesende Befehle ohne Shell-Metazeichen. Damit
 * werden Pipes, Umleitungen, Subshells und Kommandoverkettung unterbunden.
 */
object ReadOnlyAdbPolicy {

    private val ALLOWED_PREFIXES = listOf(
        "getprop",
        "pm list ",
        "ls ",
        "stat ",
        "uname",
        "id",
        "df ",
        "dumpsys battery",
        "dumpsys package ",
        "dumpsys window",
        "sha256sum ",
        "cat /proc/version",
        "wm size",
        "settings get "
    )

    private val FORBIDDEN_META = listOf(";", "|", "&&", "||", ">", "<", "`", "$(", "\n", "\r", "\\", "&")

    fun validateShellCommand(command: String, writeBlockerActive: Boolean = true): String {
        val trimmed = command.trim()
        require(trimmed.isNotEmpty()) { "Leerer ADB-Befehl." }
        if (!writeBlockerActive) return trimmed

        for (meta in FORBIDDEN_META) {
            if (trimmed.contains(meta)) {
                throw SecurityException("Read-Only-ADB blockiert Shell-Metazeichen '$meta'.")
            }
        }
        val allowed = ALLOWED_PREFIXES.any { prefix ->
            trimmed == prefix.trim() || trimmed.startsWith(prefix)
        }
        if (!allowed) {
            throw SecurityException(
                "Read-Only-ADB erlaubt nur geprüfte Lese-Befehle: ${ALLOWED_PREFIXES.joinToString(", ")}"
            )
        }
        return trimmed
    }

    fun allowedPrefixes(): List<String> = ALLOWED_PREFIXES
}

/**
 * Persistenter ADB-RSA-Schlüssel (2048 Bit) im Android-ADB-Public-Key-Format.
 *
 * Das Format entspricht exakt dem von `adb` erzeugten 524-Byte-Struktur:
 * `words(4) | n0inv(4) | n[64](256) | rr[64](256) | exponent(4)`, Base64-kodiert
 * mit Nutzer-Label und NUL-Terminator. Geräte akzeptieren den Schlüssel damit
 * ohne proprietäre Erweiterungen.
 */
class AdbKeyStore(private val storageDir: File) {

    private val privateKeyFile = File(storageDir, "adb_key.pk8")
    private val publicKeyFile = File(storageDir, "adb_key.x509")

    private val sha1DigestInfoPrefix = byteArrayOf(
        0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2B, 0x0E, 0x03, 0x02, 0x1A,
        0x05, 0x00, 0x04, 0x14
    )

    @Synchronized
    fun getOrCreateKeyPair(): KeyPair {
        storageDir.mkdirs()
        if (privateKeyFile.isFile && publicKeyFile.isFile) {
            val factory = KeyFactory.getInstance("RSA")
            val privateKey = factory.generatePrivate(PKCS8EncodedKeySpec(privateKeyFile.readBytes()))
            val publicKey = factory.generatePublic(X509EncodedKeySpec(publicKeyFile.readBytes()))
            return KeyPair(publicKey, privateKey)
        }
        val generator = KeyPairGenerator.getInstance("RSA")
        generator.initialize(2048)
        val keyPair = generator.generateKeyPair()
        writePrivate(privateKeyFile, keyPair.private.encoded)
        publicKeyFile.writeBytes(keyPair.public.encoded)
        return keyPair
    }

    fun signAuthToken(token: ByteArray): ByteArray {
        val keyPair = getOrCreateKeyPair()
        val signature = Signature.getInstance("NONEwithRSA")
        signature.initSign(keyPair.private)
        signature.update(sha1DigestInfoPrefix)
        signature.update(token)
        return signature.sign()
    }

    fun publicKeyPayload(label: String = "vaultlens@android"): ByteArray {
        val key = getOrCreateKeyPair().public as RSAPublicKey
        return encodeAdbPublicKey(key, label)
    }

    fun publicKeyFingerprintSha256(): String {
        val payload = publicKeyPayload()
        val withoutLabel = payload.copyOfRange(0, payload.indexOfFirst { it == 0.toByte() })
        return MessageDigest.getInstance("SHA-256").digest(withoutLabel)
            .joinToString("") { "%02x".format(it) }
    }

    fun deleteKeys() {
        privateKeyFile.delete()
        publicKeyFile.delete()
    }

    private fun writePrivate(file: File, bytes: ByteArray) {
        file.outputStream().use { it.write(bytes) }
        runCatching { file.setReadable(false, false); file.setReadable(true, true) }
    }

    companion object {
        const val PUBLIC_KEY_LENGTH = 524

        fun encodeAdbPublicKey(publicKey: RSAPublicKey, label: String): ByteArray {
            val words = 64
            val r32 = BigInteger.ONE.shiftLeft(32)
            val r = BigInteger.ONE.shiftLeft(2048)

            var modulus = publicKey.modulus
            val rrValue = r.modPow(BigInteger.valueOf(2), modulus)
            var rr = rrValue
            val n0inv = r32.subtract(modulus.modInverse(r32)).toInt()

            val buffer = ByteBuffer.allocate(PUBLIC_KEY_LENGTH).order(ByteOrder.LITTLE_ENDIAN)
            buffer.putInt(words)
            buffer.putInt(n0inv)
            repeat(words) {
                val (quotient, remainder) = modulus.divideAndRemainder(r32)
                buffer.putInt(remainder.toInt())
                modulus = quotient
            }
            repeat(words) {
                val (quotient, remainder) = rr.divideAndRemainder(r32)
                buffer.putInt(remainder.toInt())
                rr = quotient
            }
            buffer.putInt(publicKey.publicExponent.toInt())

            val encoded = Base64.getEncoder().encodeToString(buffer.array())
            return "$encoded $label\u0000".toByteArray(Charsets.UTF_8)
        }
    }
}
