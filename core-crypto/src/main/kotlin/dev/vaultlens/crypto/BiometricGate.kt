package dev.vaultlens.crypto

import android.os.Build
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import javax.crypto.Cipher

/**
 * Biometrische Freigabe mit Hardware-CryptoObject.
 *
 * Ein erfolgreicher Prompt gibt genau den Cipher frei, dessen Schlüssel im
 * AndroidKeyStore an `AUTH_BIOMETRIC_STRONG` gebunden ist. Der Cipher wird
 * anschließend einmalig für die angeforderte Tresoroperation verwendet.
 */
class BiometricGate(private val activity: FragmentActivity) {

    sealed interface Outcome {
        data class Success(val cipher: Cipher) : Outcome
        data class Failure(val message: String, val permanentlyInvalidated: Boolean = false) : Outcome
        data object Cancelled : Outcome
    }

    fun canAuthenticate(): Boolean {
        val manager = BiometricManager.from(activity)
        val authenticators =
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                BiometricManager.Authenticators.BIOMETRIC_STRONG
            } else {
                BiometricManager.Authenticators.BIOMETRIC_WEAK
            }
        return manager.canAuthenticate(authenticators) == BiometricManager.BIOMETRIC_SUCCESS
    }

    fun authenticate(
        title: String,
        subtitle: String,
        cipher: Cipher,
        onOutcome: (Outcome) -> Unit
    ) {
        val executor = ContextCompat.getMainExecutor(activity)
        val prompt = BiometricPrompt(
            activity,
            executor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    val unlocked = result.cryptoObject?.cipher
                    if (unlocked == null) {
                        onOutcome(Outcome.Failure("Biometrie lieferte kein CryptoObject zurück."))
                    } else {
                        onOutcome(Outcome.Success(unlocked))
                    }
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    when (errorCode) {
                        BiometricPrompt.ERROR_USER_CANCELED,
                        BiometricPrompt.ERROR_NEGATIVE_BUTTON,
                        BiometricPrompt.ERROR_CANCELED -> onOutcome(Outcome.Cancelled)
                        else -> onOutcome(
                            Outcome.Failure(
                                "Biometrie-Fehler $errorCode: $errString",
                                permanentlyInvalidated = errorCode == BiometricPrompt.ERROR_HW_NOT_PRESENT
                            )
                        )
                    }
                }

                override fun onAuthenticationFailed() {
                    // Einzelner Fehlversuch: Prompt bleibt offen, Nutzer kann es erneut versuchen.
                }
            }
        )

        val infoBuilder = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setSubtitle(subtitle)
            .setNegativeButtonText("Abbrechen")
            .setConfirmationRequired(true)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            infoBuilder.setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
        }
        prompt.authenticate(infoBuilder.build(), BiometricPrompt.CryptoObject(cipher))
    }
}
