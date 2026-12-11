package dev.vaultlens.crypto

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import java.io.File

/**
 * Panik-Flow: nicht-destruktiv als Standard.
 *
 * Sperrt den Tresor, nullt Schlüsselmaterial, leert die Zwischenablage und
 * überschreibt temporäre Dateien. Ein destruktives Löschen der Falldatenbank
 * ist ein separater, ausdrücklich zu bestätigender Opt-in-Schritt.
 */
class PanicController(
    private val context: Context,
    private val tempDirs: () -> List<File>,
    private val onLock: () -> Unit
) {

    fun panic(alsoDestroyVault: Boolean = false, vaultDestroy: (() -> Unit)? = null) {
        onLock()
        clearClipboard()
        tempDirs().forEach { dir ->
            dir.listFiles()?.forEach { file ->
                runCatching { SecureWipe.overwriteAndDelete(file) }
            }
        }
        if (alsoDestroyVault) {
            requireNotNull(vaultDestroy) { "Destruktiver Panic benötigt einen expliziten Vault-Destroy-Callback." }
            vaultDestroy()
        }
    }

    private fun clearClipboard() {
        val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        clipboard.setPrimaryClip(ClipData.newPlainText("", ""))
    }
}
