package dev.vaultlens.ui

import android.graphics.Bitmap
import android.graphics.pdf.PdfRenderer
import android.os.ParcelFileDescriptor
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.gestures.detectDragGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.unit.dp
import dev.vaultlens.WorkbenchViewModel
import dev.vaultlens.forensics.NormalizedRedactionRect
import dev.vaultlens.model.EvidenceItem
import dev.vaultlens.shizuku.ShizukuStatus
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import kotlin.math.abs
import kotlin.math.max
import kotlin.math.min

@Composable
fun DevicesPane(viewModel: WorkbenchViewModel) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(16.dp)
            .verticalScroll(rememberScrollState())
    ) {
        Text("Forensik-Geräte", style = MaterialTheme.typography.titleLarge)
        Text(
            "Alle Zugriffe sind lesend. USB-Massenspeicher läuft über libaums mit Read-Only-Blocker; " +
                "bei exFAT/NTFS oder SCSI-Timeouts greift der SAF-Fallback.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Spacer(Modifier.height(12.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(onClick = { viewModel.scanUsbDevices() }) { Text("Geräte scannen") }
            Button(onClick = { viewModel.inspectUsbAt(0) }) { Text("USB-Volume prüfen") }
        }

        Spacer(Modifier.height(16.dp))
        Text("USB-Massenspeicher", style = MaterialTheme.typography.titleMedium)
        viewModel.usbVolumes.forEach { Text("• $it", style = MaterialTheme.typography.bodySmall) }

        Spacer(Modifier.height(12.dp))
        Text("Nokia E72 / Symbian (VID 0x0421)", style = MaterialTheme.typography.titleMedium)
        viewModel.nokiaDevices.forEach { Text("• $it", style = MaterialTheme.typography.bodySmall) }

        Spacer(Modifier.height(12.dp))
        Text("Shizuku (13.1.5)", style = MaterialTheme.typography.titleMedium)
        val status = when (viewModel.shizukuStatus) {
            ShizukuStatus.READY -> "Bereit – privilegierter Read-Only-Service kann gebunden werden."
            ShizukuStatus.PERMISSION_REQUIRED -> "Läuft, aber Berechtigung fehlt."
            ShizukuStatus.NOT_RUNNING -> "Nicht aktiv. Shizuku-App starten und Dienst aktivieren."
        }
        Text(status, style = MaterialTheme.typography.bodySmall)
        Spacer(Modifier.height(6.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(onClick = { viewModel.refreshShizuku() }) { Text("Status prüfen") }
            if (viewModel.shizukuStatus == ShizukuStatus.PERMISSION_REQUIRED) {
                Button(onClick = { viewModel.requestShizukuPermission() }) { Text("Berechtigung anfragen") }
            }
        }

        Spacer(Modifier.height(12.dp))
        HorizontalDivider()
        Spacer(Modifier.height(12.dp))
        Text(
            "Bewusste Grenze: Ein Software-Write-Blocker ersetzt bei physischem Anschluss keinen " +
                "Hardware-Blocker gegen Kernel-Auto-Mounts. Für gerichtsverwertbare Sicherungen zuerst " +
                "ein Abbild erzeugen (.dd) und ausschließlich auf dem Abbild arbeiten.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}

@Composable
fun PdfPane(viewModel: WorkbenchViewModel) {
    val item = viewModel.evidence.firstOrNull { it.originalName.endsWith(".pdf", ignoreCase = true) }
    var rects by remember(item?.itemId) { mutableStateOf<List<NormalizedRedactionRect>>(emptyList()) }
    var terms by remember(item?.itemId) { mutableStateOf("") }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(16.dp)
            .verticalScroll(rememberScrollState())
    ) {
        Text("PDF-Redaktion", style = MaterialTheme.typography.titleLarge)
        Text(
            "Seiten werden als Bitmap neu gerendert; markierte Flächen werden destruktiv überschrieben. " +
                "Das Ergebnis hat keinen Textlayer, keine Metadaten und keine Alt-Revisionen.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Spacer(Modifier.height(12.dp))

        if (item == null) {
            Text(
                "Kein PDF im aktuellen Fall. Unter 'Analyse' ein PDF importieren.",
                style = MaterialTheme.typography.bodyMedium
            )
            return@Column
        }

        Text(item.originalName, style = MaterialTheme.typography.titleSmall)
        viewModel.lastPdfAnalysis?.let { analysis ->
            Text(
                "PDF ${analysis.pdfVersion} · ${analysis.pageCount} Seite(n) · " +
                    "${analysis.incrementalUpdateCount} Incremental Update(s)",
                style = MaterialTheme.typography.bodySmall
            )
        }
        Spacer(Modifier.height(8.dp))

        PdfPreview(item) { newRect -> rects = rects + newRect }
        Spacer(Modifier.height(8.dp))
        Text(
            "${rects.size} Fläche(n) markiert. Ziehen = Rechteck aufziehen (Seite 1).",
            style = MaterialTheme.typography.bodySmall
        )

        Spacer(Modifier.height(12.dp))
        OutlinedTextField(
            value = terms,
            onValueChange = { terms = it },
            label = { Text("Negativtest: Begriffe (Komma-getrennt)") },
            modifier = Modifier.fillMaxWidth()
        )
        Spacer(Modifier.height(8.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(
                onClick = {
                    viewModel.redactPdf(
                        item,
                        rects,
                        terms.split(',').map { it.trim() }.filter { it.isNotEmpty() }
                    )
                },
                enabled = rects.isNotEmpty() && !viewModel.busy
            ) { Text("Unwiderruflich redigieren") }
            Button(onClick = { rects = emptyList() }) { Text("Markierungen löschen") }
        }

        Spacer(Modifier.height(12.dp))
        viewModel.lastRedaction?.let { report ->
            Card {
                Column(modifier = Modifier.padding(12.dp)) {
                    Text("Redaktion abgeschlossen", style = MaterialTheme.typography.titleSmall)
                    Text(
                        "Seiten: ${report.pagesProcessed} · Streifen: ${report.stripsRendered}",
                        style = MaterialTheme.typography.bodySmall
                    )
                    Text("SHA-256: ${report.outputSha256}", style = MaterialTheme.typography.labelSmall)
                    if (report.verifiedCleanTerms.isNotEmpty()) {
                        Text(
                            "Negativtest bestanden für: ${report.verifiedCleanTerms.joinToString()}",
                            style = MaterialTheme.typography.bodySmall
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun PdfPreview(item: EvidenceItem, onAddRect: (NormalizedRedactionRect) -> Unit) {
    val context = LocalContext.current
    val file = remember(item.itemId) {
        File(context.filesDir, "vaultlens/" + (item.vaultRelPath ?: ""))
    }
    val bitmap by produceState<ImageBitmap?>(initialValue = null, key1 = item.itemId) {
        value = withContext(Dispatchers.IO) { renderFirstPage(file) }
    }

    var dragStart by remember { mutableStateOf<Offset?>(null) }
    var dragEnd by remember { mutableStateOf<Offset?>(null) }
    var canvasSize by remember { mutableStateOf(IntSize.Zero) }

    val image = bitmap
    if (image == null) {
        Box(modifier = Modifier.fillMaxWidth().height(180.dp), contentAlignment = Alignment.Center) {
            CircularProgressIndicator()
        }
        return
    }

    val aspectRatio = image.width.toFloat() / image.height.toFloat().coerceAtLeast(1f)
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .aspectRatio(aspectRatio)
            .onSizeChanged { canvasSize = it }
            .pointerInput(image) {
                detectDragGestures(
                    onDragStart = {
                        dragStart = it
                        dragEnd = it
                    },
                    onDrag = { change, _ -> dragEnd = change.position },
                    onDragEnd = {
                        val start = dragStart
                        val end = dragEnd
                        if (start != null && end != null && canvasSize.width > 0 && canvasSize.height > 0) {
                            val left = (min(start.x, end.x) / canvasSize.width).coerceIn(0f, 1f)
                            val right = (max(start.x, end.x) / canvasSize.width).coerceIn(0f, 1f)
                            val top = (min(start.y, end.y) / canvasSize.height).coerceIn(0f, 1f)
                            val bottom = (max(start.y, end.y) / canvasSize.height).coerceIn(0f, 1f)
                            if (right - left > 0.005f && bottom - top > 0.005f) {
                                onAddRect(NormalizedRedactionRect(0, left, top, right, bottom))
                            }
                        }
                        dragStart = null
                        dragEnd = null
                    },
                    onDragCancel = {
                        dragStart = null
                        dragEnd = null
                    }
                )
            }
    ) {
        Image(
            bitmap = image,
            contentDescription = "PDF-Vorschau Seite 1",
            modifier = Modifier.fillMaxSize(),
            contentScale = ContentScale.FillBounds
        )
        Canvas(modifier = Modifier.fillMaxSize()) {
            val start = dragStart
            val end = dragEnd
            if (start != null && end != null) {
                val topLeft = Offset(min(start.x, end.x), min(start.y, end.y))
                val size = Size(abs(end.x - start.x), abs(end.y - start.y))
                drawRect(color = Color.Red.copy(alpha = 0.35f), topLeft = topLeft, size = size)
                drawRect(color = Color.Red, topLeft = topLeft, size = size, style = Stroke(width = 2f))
            }
        }
    }
}

private fun renderFirstPage(file: File): ImageBitmap? {
    if (!file.isFile) return null
    return runCatching {
        ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY).use { pfd ->
            PdfRenderer(pfd).use { renderer ->
                if (renderer.pageCount <= 0) return null
                renderer.openPage(0).use { page ->
                    val targetWidth = 1400
                    val scale = targetWidth.toFloat() / page.width.toFloat()
                    val height = (page.height * scale).toInt().coerceAtLeast(1)
                    val bitmap = Bitmap.createBitmap(targetWidth, height, Bitmap.Config.ARGB_8888)
                    bitmap.eraseColor(android.graphics.Color.WHITE)
                    page.render(bitmap, null, null, PdfRenderer.Page.RENDER_MODE_FOR_DISPLAY)
                    bitmap.asImageBitmap()
                }
            }
        }
    }.getOrNull()
}
