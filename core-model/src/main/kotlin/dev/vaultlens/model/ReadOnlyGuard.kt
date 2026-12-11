package dev.vaultlens.model

class ReadOnlyViolationException(message: String, val target: String) : SecurityException(message)

/**
 * Einmal-Permit für genau eine Schreiboperation. Wird ausschließlich von der
 * biometrischen Freigabe (CryptoObject) ausgestellt und verfällt nach [validForMillis].
 */
class WritePermit internal constructor(
    val operation: String,
    val target: String,
    val issuedAtMillis: Long,
    val validForMillis: Long = 60_000L
) {
    fun isValid(nowMillis: Long): Boolean {
        val age = nowMillis - issuedAtMillis
        return age in 0..validForMillis
    }

    fun matches(operation: String, target: String): Boolean =
        this.operation == operation && this.target == target
}

/**
 * Zentrale Read-Only-Schranke für den Forensik-Kern.
 *
 * Grundregel: Beweismittel werden niemals beschrieben. Schreibzugriffe auf
 * abgeleitete Artefakte (Tresor, Ausgabe-PDF, Export) benötigen ein gültiges,
 * zweckgebundenes [WritePermit].
 */
class ReadOnlyGuard(
    private val clock: () -> Long = System::currentTimeMillis
) {
    private val usedPermits = HashSet<String>()
    private val log = mutableListOf<String>()

    @Synchronized
    fun auditTrail(): List<String> = log.toList()

    fun <T> write(operation: String, target: String, permit: WritePermit?, block: () -> T): T {
        val now = clock()
        if (permit == null) {
            recordDenied(operation, target, "kein Permit")
            throw ReadOnlyViolationException(
                "Schreibzugriff '$operation' auf '$target' ohne biometrische Freigabe verweigert.", target
            )
        }
        if (!permit.matches(operation, target)) {
            recordDenied(operation, target, "Permit passt nicht zu Operation/Ziel")
            throw ReadOnlyViolationException(
                "Permit für '${permit.operation}' auf '${permit.target}' gilt nicht für '$operation' auf '$target'.", target
            )
        }
        if (!permit.isValid(now)) {
            recordDenied(operation, target, "Permit abgelaufen")
            throw ReadOnlyViolationException("Permit für '$operation' ist abgelaufen.", target)
        }
        val permitKey = "${permit.operation}|${permit.target}|${permit.issuedAtMillis}"
        synchronized(this) {
            if (!usedPermits.add(permitKey)) {
                recordDenied(operation, target, "Permit bereits verbraucht")
                throw ReadOnlyViolationException("Permit für '$operation' wurde bereits verwendet.", target)
            }
            log.add("ALLOW ${clock()} $operation -> $target")
        }
        return block()
    }

    fun denyEvidenceMutation(operation: String, evidencePath: String): Nothing {
        recordDenied(operation, evidencePath, "Beweismittel ist unveränderlich")
        throw ReadOnlyViolationException(
            "Beweismittel '$evidencePath' ist schreibgeschützt; '$operation' ist unzulässig.", evidencePath
        )
    }

    @Synchronized
    private fun recordDenied(operation: String, target: String, reason: String) {
        log.add("DENY ${clock()} $operation -> $target ($reason)")
    }
}
