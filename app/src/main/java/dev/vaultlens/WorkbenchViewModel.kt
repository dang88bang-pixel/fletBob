package dev.vaultlens

import android.app.Application
import android.content.ContentResolver
import android.net.Uri
import android.provider.OpenableColumns
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import dev.vaultlens.ai.PiiDetector
import dev.vaultlens.forensics.BinarySignatures
import dev.vaultlens.forensics.NormalizedRedactionRect
import dev.vaultlens.forensics.PdfDeepAnalysis
import dev.vaultlens.forensics.PdfRedactionReport
import dev.vaultlens.model.CaseRecord
import dev.vaultlens.model.EvidenceItem
import dev.vaultlens.model.Finding
import dev.vaultlens.model.FindingEngine
import dev.vaultlens.model.Json
import dev.vaultlens.model.PolicyProfile
import dev.vaultlens.model.RedactionJob
import dev.vaultlens.model.Severity
import dev.vaultlens.model.Sha256
import dev.vaultlens.model.SourceKind
import dev.vaultlens.nativebridge.NativeArchiveBridge
import dev.vaultlens.provenance.Ed25519Signer
import dev.vaultlens.provenance.ProvenanceService
import dev.vaultlens.shizuku.ShizukuStatus
import dev.vaultlens.usb.NokiaNbuParser
import dev.vaultlens.usb.NokiaUsbMode
import dev.vaultlens.usb.UsbInspectionResult
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.security.MessageDigest
import java.time.Instant
import java.util.UUID

data class DiagnosticLine(val label: String, val ok: Boolean, val detail: String)

class WorkbenchViewModel(application: Application) : AndroidViewModel(application) {

    private val container = (application as VaultLensApp).container

    var cases by mutableStateOf<List<CaseRecord>>(emptyList()); private set
    var selectedCase by mutableStateOf<CaseRecord?>(null); private set
    var evidence by mutableStateOf<List<EvidenceItem>>(emptyList()); private set
    var findings by mutableStateOf<List<Finding>>(emptyList()); private set
    var activity by mutableStateOf<List<String>>(emptyList()); private set
    var busy by mutableStateOf(false); private set
    var statusMessage by mutableStateOf("Bereit"); private set
    var lastPdfAnalysis by mutableStateOf<PdfDeepAnalysis?>(null); private set
    var lastRedaction by mutableStateOf<PdfRedactionReport?>(null); private set
    var diagnostics by mutableStateOf<List<DiagnosticLine>>(emptyList()); private set
    var nokiaDevices by mutableStateOf<List<String>>(emptyList()); private set
    var usbVolumes by mutableStateOf<List<String>>(emptyList()); private set
    var shizukuStatus by mutableStateOf(ShizukuStatus.NOT_RUNNING); private set

    private data class Snapshot(
        val cases: List<CaseRecord>,
        val selected: CaseRecord?,
        val evidence: List<EvidenceItem>,
        val findings: List<Finding>,
        val activity: List<String>
    )

    fun refresh() = reload(selectedCase)

    fun selectCase(caseRecord: CaseRecord) = reload(caseRecord)

    private fun reload(requested: CaseRecord?) {
        if (!VaultSession.isUnlocked) {
            cases = emptyList(); evidence = emptyList(); findings = emptyList(); selectedCase = null
            return
        }
        viewModelScope.launch {
            val snapshot = withContext(Dispatchers.IO) {
                runCatching {
                    val allCases = VaultSession.cases().list()
                    val current = requested?.let { wanted -> allCases.firstOrNull { it.caseId == wanted.caseId } }
                        ?: allCases.firstOrNull()
                    val items = current?.let { VaultSession.evidence().listForCase(it.caseId) } ?: emptyList()
                    val itemFindings = items.flatMap { VaultSession.findings().listForItem(it.itemId) }
                    val audit = runCatching { VaultSession.audit().load() }.getOrDefault(emptyList())
                    Snapshot(
                        cases = allCases,
                        selected = current,
                        evidence = items,
                        findings = itemFindings,
                        activity = audit.takeLast(40)
                            .map { "${it.timestampUtc} · ${it.action} · ${it.details}" }
                            .reversed()
                    )
                }
            }
            snapshot.onSuccess { data ->
                cases = data.cases
                selectedCase = data.selected
                evidence = data.evidence
                findings = data.findings
                activity = data.activity
            }.onFailure { report("Aktualisierung fehlgeschlagen: ${it.message}") }
        }
    }

    fun createCase(title: String, profile: PolicyProfile) {
        if (title.isBlank()) { report("Fall-Titel darf nicht leer sein."); return }
        viewModelScope.launch {
            busy = true
            try {
                val record = withContext(Dispatchers.IO) {
                    val created = CaseRecord.create(title.trim(), profile)
                    VaultSession.cases().insert(created)
                    VaultSession.appendAudit("CASE_CREATE", "${created.caseId} · ${created.title}")
                    created
                }
                selectedCase = record
                refresh()
                report("Fall '${title.trim()}' angelegt.")
            } catch (t: Throwable) {
                report("Fall konnte nicht angelegt werden: ${t.message}")
            } finally { busy = false }
        }
    }

    fun importUri(uri: Uri, sourceKind: SourceKind = SourceKind.SAF) {
        val caseRecord = selectedCase ?: run { report("Zuerst einen Fall auswählen oder anlegen."); return }
        viewModelScope.launch {
            busy = true
            try {
                val imported = withContext(Dispatchers.IO) { importInternal(uri, sourceKind, caseRecord) }
                refresh()
                report(
                    "Importiert: ${imported.originalName} · SHA-256 ${imported.sha256Hex.take(16)}… · " +
                        "Entropie ${"%.2f".format(imported.shannonEntropy)} bit/Byte"
                )
            } catch (t: Throwable) {
                report("Import fehlgeschlagen: ${t.message ?: t.javaClass.simpleName}")
            } finally { busy = false }
        }
    }

    private fun importInternal(uri: Uri, sourceKind: SourceKind, caseRecord: CaseRecord): EvidenceItem {
        val resolver = getApplication<Application>().contentResolver
        val displayName = queryDisplayName(resolver, uri)
        val safeName = displayName.replace(Regex("[^A-Za-z0-9._-]"), "_").take(120)
        val destination = File(container.evidenceDir, "${System.currentTimeMillis()}_$safeName")

        var total = 0L
        val digest = MessageDigest.getInstance("SHA-256")
        resolver.openInputStream(uri)?.use { input ->
            destination.outputStream().use { output ->
                val buffer = ByteArray(64 * 1024)
                while (true) {
                    val read = input.read(buffer)
                    if (read <= 0) break
                    total += read
                    digest.update(buffer, 0, read)
                    output.write(buffer, 0, read)
                }
            }
        } ?: throw IllegalStateException("Quelle nicht lesbar: $uri")

        val sha = digest.digest().joinToString("") { "%02x".format(it) }
        check(Sha256.ofFile(destination) == sha) { "Hash-Validierung der Tresorkopie fehlgeschlagen." }

        val triage = BinarySignatures.triage(destination)
        val item = EvidenceItem(
            itemId = UUID.randomUUID().toString(),
            caseId = caseRecord.caseId,
            sourceKind = sourceKind,
            originalName = displayName,
            sizeBytes = total,
            sha256Hex = sha,
            detectedMime = triage.detectedMime,
            extensionMismatch = triage.extensionMismatch,
            polyglotFlag = triage.polyglotSignatures.size > 1,
            shannonEntropy = triage.entropy,
            vaultRelPath = destination.relativeTo(container.rootDir).path,
            acquiredUtc = Instant.now().toString()
        )

        VaultSession.evidence().insert(item)
        VaultSession.appendAudit(
            "EVIDENCE_IMPORT",
            Json.build {
                str("item_id", item.itemId)
                str("name", item.originalName)
                str("sha256", item.sha256Hex)
                num("size", item.sizeBytes)
                str("mime", item.detectedMime)
            }
        )
        analyzeImportedFile(item, destination)
        return item
    }

    private fun analyzeImportedFile(item: EvidenceItem, file: File) {
        val collected = mutableListOf<Finding>()
        fun add(engine: FindingEngine, severity: Severity, summary: String, sensitive: Boolean = false) {
            collected.add(
                Finding(
                    findingId = UUID.randomUUID().toString(),
                    itemId = item.itemId,
                    engine = engine,
                    severity = severity,
                    summary = summary,
                    sensitive = sensitive
                )
            )
        }

        add(
            FindingEngine.METADATA,
            Severity.INFO,
            "Triage: ${item.detectedMime}, Entropie ${"%.2f".format(item.shannonEntropy)} bit/Byte" +
                if (item.extensionMismatch) ", Endung passt nicht zur Signatur" else ""
        )

        val lowerName = item.originalName.lowercase()
        when {
            lowerName.endsWith(".pdf") || item.detectedMime == "application/pdf" -> {
                val analysis = container.pdfAnalyzer.analyze(file)
                lastPdfAnalysis = analysis
                analysis.riskFlags.forEach { add(FindingEngine.PDF, severityForFlag(it), it) }
                add(FindingEngine.PDF, Severity.INFO, "${analysis.pageCount} Seite(n), PDF ${analysis.pdfVersion}")
            }
            lowerName.endsWith(".docx") || lowerName.endsWith(".xlsx") || lowerName.endsWith(".pptx") ||
                item.detectedMime == "application/zip" -> {
                val office = container.officeAnalyzer.analyzeReadOnly(file)
                office.riskFlags.forEach { add(FindingEngine.OFFICE, severityForFlag(it), it) }
                if (NativeArchiveBridge.isAvailable) {
                    val archive = container.archiveAnalyzer.analyzeRecursively(file)
                    archive.totalRiskFlags.forEach { add(FindingEngine.ARCHIVE, Severity.MEDIUM, it) }
                } else {
                    add(FindingEngine.ARCHIVE, Severity.INFO, NativeArchiveBridge.versionOrError())
                }
            }
            item.detectedMime == "application/x-ole-storage" -> {
                container.officeAnalyzer.analyzeReadOnly(file).riskFlags.forEach {
                    add(FindingEngine.OFFICE, severityForFlag(it), it)
                }
            }
            item.detectedMime == "application/vnd.sqlite3" -> {
                val reportData = container.sqliteAnalyzer.analyzeReadOnly(file)
                add(
                    FindingEngine.SQLITE,
                    if (reportData.integrityCheck.equals("ok", true)) Severity.INFO else Severity.MEDIUM,
                    "SQLite: ${reportData.tables.size} Tabelle(n), Seite ${reportData.pageSize} Byte, " +
                        "Integrity '${reportData.integrityCheck}', WAL=${reportData.wal.present}"
                )
                if (reportData.freelistPageCount > 0) {
                    add(
                        FindingEngine.SQLITE,
                        Severity.MEDIUM,
                        "${reportData.freelistPageCount} Freelist-Seite(n), " +
                            "${reportData.freelistRecoveredStrings.size} Carving-String(s)"
                    )
                }
            }
            item.detectedMime.startsWith("image/") -> {
                val metadata = container.metadataForensics.analyze(file)
                if (metadata.hasGps) add(FindingEngine.METADATA, Severity.HIGH, "GPS-Metadaten vorhanden", true)
                if (metadata.trailingBytesAfterEoi > 0) {
                    add(FindingEngine.METADATA, Severity.MEDIUM, "${metadata.trailingBytesAfterEoi} Byte nach EOI")
                }
                metadata.jpegQuantTables.forEach {
                    add(FindingEngine.METADATA, Severity.INFO, "DQT-ID ${it.id}, ${it.precisionBits} Bit")
                }
            }
            lowerName.endsWith(".apk") -> {
                val audit = container.apkAudit.verify(file)
                add(
                    FindingEngine.APKSIG,
                    if (audit.verified) Severity.INFO else Severity.HIGH,
                    "APK-Signatur ${if (audit.verified) "verifiziert" else "NICHT verifiziert"}; " +
                        "${audit.signers.size} Signer, ${audit.errors.size} Fehler"
                )
            }
            lowerName.endsWith(".nbu") -> {
                val nbu = NokiaNbuParser.inspect(file)
                add(
                    FindingEngine.USB,
                    Severity.INFO,
                    ".nbu: ${nbu.vcards.size} vCard(s), ${nbu.smsMessages.size} vMsg(s), " +
                        "${nbu.calendarItems.size} vCalendar(s), ${nbu.embeddedJpegCount} JPEG-Signatur(en)"
                )
                nbu.notes.forEach { add(FindingEngine.USB, Severity.INFO, it) }
            }
            lowerName.endsWith(".dd") || lowerName.endsWith(".raw") -> {
                val imaging = container.imagingBridge.inspect(file)
                add(
                    FindingEngine.IMAGING,
                    if (imaging.supported) Severity.INFO else Severity.MEDIUM,
                    "${imaging.format}: ${imaging.partitionHints.size} Partition(en), ${imaging.entropyClass}" +
                        (imaging.limitation?.let { " · $it" } ?: "")
                )
            }
        }

        VaultSession.findings().insertAll(collected)
        VaultSession.appendAudit("ANALYSIS", "${item.itemId} · ${collected.size} Finding(s)")
    }

    private fun severityForFlag(flag: String): Severity = when {
        flag.startsWith("KRITISCH") -> Severity.CRITICAL
        flag.startsWith("WARNUNG") -> Severity.HIGH
        flag.startsWith("FORENSIK") -> Severity.MEDIUM
        else -> Severity.INFO
    }

    fun redactPdf(item: EvidenceItem, rects: List<NormalizedRedactionRect>, absentTerms: List<String>) {
        if (rects.isEmpty()) { report("Keine Redaktionsflächen markiert."); return }
        val terms = absentTerms.map { it.trim() }.filter { it.isNotEmpty() }.distinct()
        if (terms.isEmpty()) {
            report(
                "Negativprüfung ist Pflicht: bitte die zu entfernenden Begriffe (z. B. den Namen) " +
                    "angeben, damit die Ausgabe danach geprüft werden kann."
            )
            return
        }
        val relative = item.vaultRelPath
        if (relative == null) { report("Kein Tresorpfad für dieses Beweismittel."); return }
        val source = File(container.rootDir, relative)
        if (!source.isFile) { report("Quelldatei fehlt: $relative"); return }

        viewModelScope.launch {
            busy = true
            try {
                val result = withContext(Dispatchers.IO) {
                    val output = File(container.outputDir, "redacted_${System.currentTimeMillis()}_${item.originalName}")
                    val reportData = container.pdfRedactor.redact(
                        sourcePdf = source,
                        outputPdf = output,
                        redactions = rects,
                        verifyAbsentTerms = terms
                    )
                    VaultSession.redactions().insert(
                        RedactionJob(
                            jobId = UUID.randomUUID().toString(),
                            sourceItemId = item.itemId,
                            outputName = output.name,
                            outputSha256 = reportData.outputSha256,
                            dpi = 250,
                            regionsJson = Json.arrayBuild { rects.forEach { rect ->
                                obj {
                                    num("page", rect.pageIndex.toLong())
                                    num("left", rect.left.toDouble())
                                    num("top", rect.top.toDouble())
                                    num("right", rect.right.toDouble())
                                    num("bottom", rect.bottom.toDouble())
                                }
                            } },
                            negativeCheckPassed = reportData.verifiedCleanTerms.isNotEmpty(),
                            createdAtUtc = Instant.now().toString()
                        )
                    )
                    VaultSession.appendAudit("PDF_REDACTION", "${item.itemId} · ${reportData.regionsRedacted} Flächen")
                    reportData
                }
                lastRedaction = result
                report("Redaktion abgeschlossen: ${result.regionsRedacted} Fläche(n), ${result.stripsRendered} Streifen.")
            } catch (t: Throwable) {
                report("Redaktion abgebrochen: ${t.message}")
            } finally { busy = false }
        }
    }

    fun exportCase() {
        val caseRecord = selectedCase ?: run { report("Kein Fall ausgewählt."); return }
        viewModelScope.launch {
            busy = true
            try {
                val output = withContext(Dispatchers.IO) {
                    val items = VaultSession.evidence().listForCase(caseRecord.caseId)
                    val caseFindings = items.flatMap { VaultSession.findings().listForItem(it.itemId) }
                    val auditEntries = VaultSession.audit().load()
                    val verification = VaultSession.audit().verify()
                    val signer = Ed25519Signer.loadOrCreate(File(container.rootDir, "case-signing-key.bin"))
                    val exportDir = File(container.outputDir, "export_${caseRecord.caseId.take(8)}")
                    ProvenanceService(signer).export(
                        outputDir = exportDir,
                        case = caseRecord,
                        evidence = items,
                        findings = caseFindings,
                        audit = auditEntries,
                        auditVerificationValid = verification.valid
                    )
                    exportDir
                }
                report("Export geschrieben: ${output.absolutePath}")
            } catch (t: Throwable) {
                report("Export fehlgeschlagen: ${t.message}")
            } finally { busy = false }
        }
    }

    fun runDiagnostics() {
        viewModelScope.launch {
            busy = true
            try {
                diagnostics = withContext(Dispatchers.Default) {
                    val lines = mutableListOf<DiagnosticLine>()
                    lines.add(DiagnosticLine("Native libvaultlens_native.so", NativeArchiveBridge.isAvailable, NativeArchiveBridge.versionOrError()))
                    val tessMissing = container.ocrEngine.missingModelReason(listOf("deu", "eng"))
                    lines.add(DiagnosticLine("Tesseract-Modelle (deu+eng)", tessMissing == null, tessMissing ?: "installiert"))
                    lines.add(DiagnosticLine("Sherpa-ONNX Whisper", container.audioEngine.isReady(), container.audioEngine.missingReason() ?: "bereit"))
                    val adb = runCatching { container.adbKeyStore.publicKeyFingerprintSha256() }.getOrElse { "Fehler: ${it.message}" }
                    lines.add(DiagnosticLine("ADB-RSA-Schlüssel", !adb.startsWith("Fehler"), adb))
                    val dbCheck = runCatching {
                        val verification = VaultSession.audit().verify()
                        verification.valid to "Einträge=${verification.checkedEntries}, gültig=${verification.valid}"
                    }.getOrElse { false to "Tresor gesperrt: ${it.message}" }
                    lines.add(DiagnosticLine("Audit-Kette (DB)", dbCheck.first, dbCheck.second))
                    val fileCheck = runCatching { verifyAuditFile() }.getOrElse { "Fehler: ${it.message}" }
                    lines.add(DiagnosticLine("Audit-Datei (JSONL)", !fileCheck.startsWith("MANIPULIERT"), fileCheck))
                    val emailCheck = PiiDetector.detect("Kontakt: max.mustermann@example.org, IBAN DE89370400440532013000")
                    lines.add(
                        DiagnosticLine(
                            "PII-Checksummen (IBAN/E-Mail)",
                            emailCheck.isNotEmpty(),
                            emailCheck.joinToString { "${it.kind}:${it.masked}" }.ifEmpty { "keine Treffer" }
                        )
                    )
                    lines
                }
                report("Diagnose: ${diagnostics.count { it.ok }}/${diagnostics.size} Prüfungen OK")
            } finally { busy = false }
        }
    }

    private fun verifyAuditFile(): String {
        val load = container.auditLog.load()
        return if (load.verification.valid) {
            "OK (${load.verification.checkedEntries} Einträge)"
        } else {
            "MANIPULIERT bei Seq ${load.verification.firstBrokenSeq}: ${load.verification.reason}"
        }
    }

    fun scanUsbDevices() {
        viewModelScope.launch {
            busy = true
            try {
                usbVolumes = withContext(Dispatchers.IO) {
                    container.usbBridge.discoverMassStorageDevices().map { device ->
                        val permission = if (container.usbBridge.hasPermission(device.usbDevice)) "Freigabe vorhanden"
                        else "Freigabe erforderlich"
                        "USB-MSC: ${device.usbDevice.deviceName} · VID 0x%04X · PID 0x%04X · %s"
                            .format(device.usbDevice.vendorId, device.usbDevice.productId, permission)
                    }
                }.ifEmpty { listOf("Kein USB-Massenspeicher angeschlossen.") }

                nokiaDevices = withContext(Dispatchers.IO) {
                    container.mtpBridge.detectNokiaDevices().map { detection ->
                        "Nokia: ${detection.productName} · Modus ${modeLabel(detection.mode)} · ${detection.guidance}"
                    }
                }.ifEmpty { listOf("Kein Nokia-Gerät (VID 0x0421) erkannt.") }

                shizukuStatus = container.shizukuBridge.status()
                report("Gerätescan abgeschlossen.")
            } catch (t: Throwable) {
                report("Gerätescan fehlgeschlagen: ${t.message}")
            } finally { busy = false }
        }
    }

    fun inspectUsbAt(index: Int) {
        viewModelScope.launch {
            busy = true
            try {
                report(
                    withContext(Dispatchers.IO) {
                        val devices = container.usbBridge.discoverMassStorageDevices()
                        val device = devices.getOrNull(index) ?: return@withContext "Kein Gerät an Position $index."
                        if (!container.usbBridge.hasPermission(device.usbDevice)) {
                            container.usbBridge.requestPermission(device.usbDevice)
                            return@withContext "USB-Freigabe angefragt – Dialog bestätigen und erneut scannen."
                        }
                        when (val result = container.usbBridge.inspectReadOnly(device)) {
                            is UsbInspectionResult.Success ->
                                "Volume '${result.summary.volumeLabel}' (${result.summary.capacityBytes} Byte), " +
                                    "${result.entries.size} Einträge" + if (result.truncated) " (gekürzt)" else ""
                            is UsbInspectionResult.Failure ->
                                "Fehler: ${result.reason}" + if (result.safFallbackRecommended) " · SAF-Fallback empfohlen" else ""
                        }
                    }
                )
            } finally { busy = false }
        }
    }

    fun refreshShizuku() { shizukuStatus = container.shizukuBridge.status() }

    fun requestShizukuPermission() {
        container.shizukuBridge.requestPermission()
        refreshShizuku()
    }

    fun detectPiiInText(text: String): List<String> =
        PiiDetector.detect(text).map { "${it.kind}: ${it.masked}" }

    private fun modeLabel(mode: NokiaUsbMode): String = when (mode) {
        NokiaUsbMode.MASS_STORAGE_MSC -> "Massenspeicher"
        NokiaUsbMode.MEDIA_TRANSFER_MTP -> "MTP"
        NokiaUsbMode.PC_SUITE_CDC_ACM -> "CDC-ACM/PC-Suite"
        NokiaUsbMode.UNKNOWN -> "unbekannt"
    }

    private fun report(message: String) { statusMessage = message }

    private fun queryDisplayName(resolver: ContentResolver, uri: Uri): String {
        resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { cursor ->
            if (cursor.moveToFirst()) {
                val name = cursor.getString(0)
                if (!name.isNullOrBlank()) return name
            }
        }
        return uri.lastPathSegment?.substringAfterLast('/') ?: "unbenannt.bin"
    }
}
