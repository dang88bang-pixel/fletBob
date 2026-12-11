package dev.vaultlens.forensics

import com.android.apksig.ApkVerifier
import dev.vaultlens.model.Sha256
import java.io.File
import java.security.MessageDigest

data class ApkSignerSummary(
    val subject: String,
    val issuer: String,
    val certificateSha256: String,
    val verifiedV1: Boolean,
    val verifiedV2: Boolean,
    val verifiedV3: Boolean
)

data class ApkSignatureReport(
    val fileName: String,
    val sha256: String,
    val verified: Boolean,
    val signers: List<ApkSignerSummary>,
    val errors: List<String>,
    val warnings: List<String>
)

/**
 * APK-Signaturprüfung mit apksig (AOSP).
 *
 * Prüft v1/v2/v3-Schemata und liefert Zertifikats-Fingerprints. Die Prüfung
 * arbeitet rein lesend auf der Datei.
 */
class ApkSignatureAudit {

    fun verify(apk: File): ApkSignatureReport {
        require(apk.isFile) { "APK fehlt: ${apk.absolutePath}" }
        val result = runCatching {
            ApkVerifier.Builder(apk)
                .setMinCheckedPlatformVersion(24)
                .build()
                .verify()
        }.getOrElse { error ->
            return ApkSignatureReport(
                fileName = apk.name,
                sha256 = Sha256.ofFile(apk),
                verified = false,
                signers = emptyList(),
                errors = listOf("apksig-Fehler: ${error.message ?: error.javaClass.simpleName}"),
                warnings = emptyList()
            )
        }

        val signers = result.signers.map { signer ->
            val certificate = signer.certificates.first()
            ApkSignerSummary(
                subject = certificate.subjectX500Principal.name,
                issuer = certificate.issuerX500Principal.name,
                certificateSha256 = MessageDigest.getInstance("SHA-256")
                    .digest(certificate.encoded)
                    .joinToString("") { "%02x".format(it) },
                verifiedV1 = signer.isVerifiedUsingV1Scheme,
                verifiedV2 = signer.isVerifiedUsingV2Scheme,
                verifiedV3 = signer.isVerifiedUsingV3Scheme
            )
        }

        return ApkSignatureReport(
            fileName = apk.name,
            sha256 = Sha256.ofFile(apk),
            verified = result.isVerified,
            signers = signers,
            errors = result.errors.map { it.toString() },
            warnings = result.warnings.map { it.toString() }
        )
    }
}
