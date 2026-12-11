package dev.vaultlens.shizuku

import android.content.ComponentName
import android.content.Context
import android.content.ServiceConnection
import android.content.pm.PackageManager
import android.os.IBinder
import androidx.annotation.Keep
import dev.vaultlens.adb.ReadOnlyAdbPolicy
import rikka.shizuku.Shizuku
import java.io.File
import java.util.concurrent.TimeUnit

/**
 * Privilegierter Shizuku-UserService (ADR-freie AIDL-Variante).
 *
 * Läuft im von Shizuku gestarteten Prozess mit ADB-/Root-Rechten und führt
 * ausschließlich Befehle aus, die [ReadOnlyAdbPolicy] passieren. Es gibt keinen
 * Schreib-, Lösch- oder Package-Installationspfad.
 */
@Keep
class ShizukuForensicUserService : IShizukuForensicService.Stub() {

    override fun runReadOnlyCommand(command: String): String {
        val safe = ReadOnlyAdbPolicy.validateShellCommand(command, writeBlockerActive = true)
        val parts = safe.split(" ").filter { it.isNotBlank() }
        if (parts.isEmpty()) return ""
        val process = ProcessBuilder(parts)
            .redirectErrorStream(true)
            .start()
        val output = process.inputStream.bufferedReader().use { it.readText() }
        if (!process.waitFor(10, TimeUnit.SECONDS)) {
            process.destroyForcibly()
            throw IllegalStateException("Befehl überschritt das 10-Sekunden-Limit: $safe")
        }
        return output
    }

    override fun statPath(path: String): String {
        val file = File(path)
        if (!file.exists()) return "NOT_FOUND"
        return buildString {
            append("exists=true;dir=").append(file.isDirectory)
            append(";size=").append(file.length())
            append(";modified=").append(file.lastModified())
            append(";readable=").append(file.canRead())
        }
    }

    override fun destroy() {
        System.exit(0)
    }
}

enum class ShizukuStatus { NOT_RUNNING, PERMISSION_REQUIRED, READY }

class ShizukuBridge(private val context: Context) {

    companion object {
        const val REQUEST_CODE_SHIZUKU = 4201
    }

    private var boundService: IShizukuForensicService? = null

    private val userServiceArgs: Shizuku.UserServiceArgs by lazy {
        Shizuku.UserServiceArgs(
            ComponentName(context.packageName, ShizukuForensicUserService::class.java.name)
        )
            .daemon(false)
            .processNameSuffix("vaultlens_ro_service")
            .debuggable(false)
            .version(1)
    }

    private val connection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
            boundService = IShizukuForensicService.Stub.asInterface(service)
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            boundService = null
        }
    }

    fun status(): ShizukuStatus {
        if (!Shizuku.pingBinder()) return ShizukuStatus.NOT_RUNNING
        if (Shizuku.isPreV11()) return ShizukuStatus.NOT_RUNNING
        return if (Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED) {
            ShizukuStatus.READY
        } else {
            ShizukuStatus.PERMISSION_REQUIRED
        }
    }

    fun requestPermission() {
        if (Shizuku.pingBinder() && !Shizuku.isPreV11() &&
            Shizuku.checkSelfPermission() != PackageManager.PERMISSION_GRANTED
        ) {
            Shizuku.requestPermission(REQUEST_CODE_SHIZUKU)
        }
    }

    fun bindReadOnlyService(): Boolean {
        if (status() != ShizukuStatus.READY) return false
        Shizuku.bindUserService(userServiceArgs, connection)
        return true
    }

    fun unbindReadOnlyService() {
        runCatching { Shizuku.unbindUserService(userServiceArgs, connection, true) }
        boundService = null
    }

    fun executeReadOnly(command: String): String {
        val service = boundService
            ?: throw IllegalStateException("Shizuku-UserService ist nicht gebunden (bindReadOnlyService).")
        return service.runReadOnlyCommand(command)
    }

    fun stat(path: String): String {
        val service = boundService ?: throw IllegalStateException("Shizuku-UserService ist nicht gebunden.")
        return service.statPath(path)
    }
}
