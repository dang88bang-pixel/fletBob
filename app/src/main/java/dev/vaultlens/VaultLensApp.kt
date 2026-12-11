package dev.vaultlens

import android.app.Application
import dev.vaultlens.ai.SherpaOnnxAudioEngine
import dev.vaultlens.ai.TessDataManager
import dev.vaultlens.ai.TesseractOcrEngine
import dev.vaultlens.adb.AdbKeyStore
import dev.vaultlens.adb.UsbAdbBridge
import dev.vaultlens.adb.WirelessAdbBridge
import dev.vaultlens.crypto.DualKeyVault
import dev.vaultlens.crypto.VaultKeyStore
import dev.vaultlens.forensics.ApkSignatureAudit
import dev.vaultlens.forensics.DeepArchiveAnalyzer
import dev.vaultlens.forensics.MetadataForensics
import dev.vaultlens.forensics.OfficeDeepAnalyzer
import dev.vaultlens.forensics.PdfAnalyzer
import dev.vaultlens.forensics.PdfTileRedactor
import dev.vaultlens.forensics.SqliteForensicAnalyzer
import dev.vaultlens.imaging.ImagingContainerBridge
import dev.vaultlens.model.AuditLogStore
import dev.vaultlens.shizuku.ShizukuBridge
import dev.vaultlens.usb.MtpAndNokiaE72Bridge
import dev.vaultlens.usb.NokiaCdcAtBridge
import dev.vaultlens.usb.ReadOnlyUsbStorageBridge
import dev.vaultlens.usb.SafFallbackBridge
import java.io.File

/**
 * Manuelle Dependency Injection – bewusst ohne DI-Framework, damit der
 * Abhängigkeitsgraph im Audit nachvollziehbar bleibt.
 *
 * Alle Verzeichnisse liegen im App-internen Speicher
 * (`/data/data/dev.vaultlens/...`) und sind damit vom Gate-Hub-Prozess eines
 * separaten Build-Flavors isolierbar.
 */
class AppContainer(application: Application) {

    val rootDir: File = File(application.filesDir, "vaultlens").apply { mkdirs() }
    val evidenceDir: File = File(rootDir, "evidence").apply { mkdirs() }
    val outputDir: File = File(rootDir, "output").apply { mkdirs() }
    val scratchDir: File = File(application.cacheDir, "workbench").apply { mkdirs() }
    val modelDir: File = File(rootDir, "models").apply { mkdirs() }
    val asrModelDir: File = File(modelDir, "sherpa-onnx").apply { mkdirs() }
    val adbKeyDir: File = File(rootDir, "adb").apply { mkdirs() }

    val auditLog = AuditLogStore(File(rootDir, "audit.jsonl"))
    val keyStore = VaultKeyStore()
    val dualKeyVault = DualKeyVault(application, keyStore)

    val safBridge = SafFallbackBridge(application)
    val usbBridge = ReadOnlyUsbStorageBridge(application)
    val mtpBridge = MtpAndNokiaE72Bridge(application)
    val cdcBridge = NokiaCdcAtBridge(application)
    val imagingBridge = ImagingContainerBridge()

    val adbKeyStore = AdbKeyStore(adbKeyDir)
    val usbAdbBridge = UsbAdbBridge(application, adbKeyStore)
    val wirelessAdbBridge = WirelessAdbBridge(application, adbKeyStore)
    val shizukuBridge = ShizukuBridge(application)

    val pdfAnalyzer = PdfAnalyzer()
    val pdfRedactor = PdfTileRedactor()
    val archiveAnalyzer = DeepArchiveAnalyzer(scratchDir)
    val sqliteAnalyzer = SqliteForensicAnalyzer(scratchDir)
    val officeAnalyzer = OfficeDeepAnalyzer()
    val metadataForensics = MetadataForensics()
    val apkAudit = ApkSignatureAudit()

    val tessDataManager = TessDataManager(modelDir)
    val ocrEngine = TesseractOcrEngine(tessDataManager)
    val audioEngine = SherpaOnnxAudioEngine(asrModelDir)
}

class VaultLensApp : Application() {
    lateinit var container: AppContainer
        private set

    override fun onCreate() {
        super.onCreate()
        container = AppContainer(this)
    }
}
