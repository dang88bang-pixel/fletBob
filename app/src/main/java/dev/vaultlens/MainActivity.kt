package dev.vaultlens

import android.os.Bundle
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.Surface
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.lifecycleScope
import dev.vaultlens.crypto.BiometricGate
import dev.vaultlens.crypto.DualKeyVault
import dev.vaultlens.db.VaultDatabase
import dev.vaultlens.ui.LockScreen
import dev.vaultlens.ui.VaultLensTheme
import dev.vaultlens.ui.WorkbenchShell
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.Arrays

/**
 * Einzige Activity. `FLAG_SECURE` verhindert Screenshots und die Anzeige in der
 * Recents-Vorschau – auch während der Biometrie-Prompts.
 */
class MainActivity : FragmentActivity() {

    private lateinit var vault: DualKeyVault
    private lateinit var biometricGate: BiometricGate
    private lateinit var container: AppContainer

    private var locked by mutableStateOf(true)
    private var initializing by mutableStateOf(false)
    private var lockMessage by mutableStateOf<String?>(null)
    private var working by mutableStateOf(false)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)

        container = (application as VaultLensApp).container
        vault = container.dualKeyVault
        biometricGate = BiometricGate(this)
        initializing = !vault.isInitialized()

        setContent {
            VaultLensTheme {
                Surface(modifier = Modifier.fillMaxSize()) {
                    if (locked) {
                        LockScreen(
                            initializing = initializing,
                            working = working,
                            message = lockMessage,
                            onUnlock = ::unlockVault
                        )
                    } else {
                        WorkbenchShell(onLock = ::lockVault)
                    }
                }
            }
        }
    }

    private fun unlockVault(passphrase: CharArray) {
        if (working) return
        if (!biometricGate.canAuthenticate()) {
            lockMessage = "Keine starke Biometrie eingerichtet. Bitte in den Android-Einstellungen " +
                "Fingerabdruck/Gesicht hinterlegen (VaultLens nutzt ausschließlich BIOMETRIC_STRONG)."
            return
        }
        working = true
        lockMessage = null

        val session = runCatching {
            if (initializing) vault.beginInitialization() else vault.beginUnlock()
        }.getOrElse { error ->
            working = false
            lockMessage = "Tresor nicht verfügbar: ${error.message}"
            return
        }

        val cipher = when (session) {
            is DualKeyVault.InitializationSession -> session.cipher
            is DualKeyVault.UnlockSession -> session.cipher
            else -> null
        }
        if (cipher == null) {
            working = false
            lockMessage = "Kein Cipher für die Biometrie verfügbar."
            return
        }

        biometricGate.authenticate(
            title = if (initializing) "Tresor einrichten" else "Tresor entsperren",
            subtitle = "Dual-Key: Biometrie + Passphrase",
            cipher = cipher
        ) { outcome ->
            when (outcome) {
                is BiometricGate.Outcome.Success -> {
                    lifecycleScope.launch {
                        try {
                            val masterKey = withContext(Dispatchers.Default) {
                                when (session) {
                                    is DualKeyVault.InitializationSession -> session.complete(passphrase)
                                    is DualKeyVault.UnlockSession -> session.complete(passphrase)
                                    else -> throw IllegalStateException("Unbekannte Tresor-Session.")
                                }
                            }
                            val database = withContext(Dispatchers.IO) {
                                VaultDatabase(applicationContext, masterKey)
                            }
                            VaultSession.unlock(masterKey, database)
                            Arrays.fill(masterKey, 0.toByte())
                            // Kein Hash und kein Klartext der Passphrase im Audit-Log.
                            container.auditLog.append(
                                "VAULT_UNLOCK",
                                "unlock=${if (initializing) "init" else "resume"}"
                            )
                            initializing = false
                            locked = false
                            lockMessage = null
                        } catch (t: Throwable) {
                            lockMessage = "Entsperrung fehlgeschlagen: ${t.message}"
                            if (t is java.security.GeneralSecurityException) {
                                lockMessage += " (Keystore-Schlüssel eventuell durch Biometrie-Änderung invalidiert – " +
                                    "Tresor zurücksetzen und neu einrichten.)"
                            }
                        } finally {
                            working = false
                            passphrase.fill('\u0000')
                        }
                    }
                }
                is BiometricGate.Outcome.Failure -> {
                    when (session) {
                        is DualKeyVault.InitializationSession -> session.abort()
                        else -> Unit
                    }
                    working = false
                    passphrase.fill('\u0000')
                    lockMessage = outcome.message
                }
                BiometricGate.Outcome.Cancelled -> {
                    when (session) {
                        is DualKeyVault.InitializationSession -> session.abort()
                        else -> Unit
                    }
                    working = false
                    passphrase.fill('\u0000')
                    lockMessage = "Biometrie abgebrochen."
                }
            }
        }
    }

    private fun lockVault() {
        VaultSession.lock()
        locked = true
    }

    override fun onDestroy() {
        if (isFinishing) VaultSession.lock()
        super.onDestroy()
    }
}
