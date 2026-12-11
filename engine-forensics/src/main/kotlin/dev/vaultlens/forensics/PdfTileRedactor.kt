package dev.vaultlens.forensics

import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Matrix
import android.graphics.Paint
import android.graphics.PorterDuff
import android.graphics.PorterDuffXfermode
import android.graphics.RectF
import android.graphics.pdf.PdfDocument
import android.graphics.pdf.PdfRenderer
import android.os.ParcelFileDescriptor
import dev.vaultlens.model.Sha256
import java.io.File
import java.io.FileOutputStream

/**
 * Unwiderrufliche PDF-Redaktion durch vollständiges Neu-Rendern.
 *
 * Ablauf je Seite:
 * 1. Rendern in vertikale Streifen mit hartem Pixelbudget (OOM-Schutz auf 8 GB RAM).
 * 2. Destruktives Überschreiben der markierten Flächen mit deckendem Schwarz
 *    (`PorterDuff.Mode.SRC`).
 * 3. Aufbau eines neuen PDFs ohne Textlayer, Vektoren, Annotationen, JavaScript,
 *    EmbeddedFiles, XMP und ohne alte Revisionen.
 * 4. Negativprüfung auf Rohbytes und Flate-Streams; bei Treffer wird die
 *    Ausgabedatei gelöscht und eine [SecurityException] geworfen.
 *
 * Das Quell-PDF wird ausschließlich lesend geöffnet und niemals überschrieben.
 */
class PdfTileRedactor(
    private val maxPixelsPerBitmap: Long = 16_000_000L
) {

    fun redact(
        sourcePdf: File,
        outputPdf: File,
        redactions: List<NormalizedRedactionRect>,
        verifyAbsentTerms: List<String> = emptyList(),
        renderDpi: Int = 250,
        stopAfterPage: Int? = null
    ): PdfRedactionReport {
        require(sourcePdf.isFile) { "Quell-PDF fehlt: ${sourcePdf.absolutePath}" }
        require(sourcePdf.canonicalPath != outputPdf.canonicalPath) {
            "Schreibschutz: Quell-PDF darf niemals überschrieben werden."
        }
        require(verifyAbsentTerms.isNotEmpty()) {
            "Die Negativprüfung ist Pflicht: mindestens ein entfernter Begriff muss angegeben werden."
        }
        require(renderDpi in 120..360) { "renderDpi muss zwischen 120 und 360 liegen." }
        require(maxPixelsPerBitmap >= 1_000_000L) { "Pixelbudget zu klein (min. 1 MP)." }

        val scale = renderDpi / 72f
        val byPage = redactions.groupBy { it.pageIndex }
        val document = PdfDocument()
        var processedPages = 0
        var strips = 0
        var optimized = false

        try {
            ParcelFileDescriptor.open(sourcePdf, ParcelFileDescriptor.MODE_READ_ONLY).use { pfd ->
                PdfRenderer(pfd).use { renderer ->
                    val lastPage = minOf(renderer.pageCount - 1, stopAfterPage ?: (renderer.pageCount - 1))
                    for (pageIndex in 0..lastPage) {
                        renderer.openPage(pageIndex).use { page ->
                            val pageWidthPt = page.width
                            val pageHeightPt = page.height
                            val pageWidthPx = (pageWidthPt * scale).toInt().coerceAtLeast(1)
                            val pageHeightPx = (pageHeightPt * scale).toInt().coerceAtLeast(1)

                            val maxStripHeightPx = (maxPixelsPerBitmap / pageWidthPx).toInt()
                                .coerceAtLeast(1)
                            val fullPage = pageHeightPx <= maxStripHeightPx
                            if (!fullPage) optimized = true

                            val pageInfo = PdfDocument.PageInfo
                                .Builder(pageWidthPt, pageHeightPt, pageIndex + 1)
                                .create()
                            val outputPage = document.startPage(pageInfo)
                            val outputCanvas = outputPage.canvas
                            val destPaint = Paint().apply { isAntiAlias = true; isFilterBitmap = true }

                            var stripTopPx = 0
                            while (stripTopPx < pageHeightPx) {
                                val stripHeightPx = minOf(maxStripHeightPx, pageHeightPx - stripTopPx)
                                val bitmap = Bitmap.createBitmap(
                                    pageWidthPx, stripHeightPx, Bitmap.Config.ARGB_8888
                                )
                                try {
                                    val canvas = Canvas(bitmap)
                                    canvas.drawColor(Color.WHITE)

                                    val matrix = Matrix()
                                    matrix.setScale(scale, scale)
                                    matrix.postTranslate(0f, -stripTopPx.toFloat())
                                    page.render(bitmap, null, matrix, PdfRenderer.Page.RENDER_MODE_FOR_PRINT)

                                    val blackPaint = Paint().apply {
                                        color = Color.BLACK
                                        style = Paint.Style.FILL
                                        isAntiAlias = false
                                        xfermode = PorterDuffXfermode(PorterDuff.Mode.SRC)
                                    }
                                    byPage[pageIndex].orEmpty().forEach { rect ->
                                        val left = rect.left * pageWidthPx
                                        val top = rect.top * pageHeightPx - stripTopPx
                                        val right = rect.right * pageWidthPx
                                        val bottom = rect.bottom * pageHeightPx - stripTopPx
                                        canvas.drawRect(left, top, right, bottom, blackPaint)
                                    }

                                    val destRect = RectF(
                                        0f,
                                        stripTopPx / scale,
                                        pageWidthPt.toFloat(),
                                        (stripTopPx + stripHeightPx) / scale
                                    )
                                    outputCanvas.drawBitmap(bitmap, null, destRect, destPaint)
                                    strips++
                                } finally {
                                    bitmap.recycle()
                                }
                                stripTopPx += stripHeightPx
                            }

                            document.finishPage(outputPage)
                            processedPages++
                        }
                    }
                }
            }

            outputPdf.parentFile?.mkdirs()
            FileOutputStream(outputPdf).use { document.writeTo(it) }
        } finally {
            document.close()
        }

        val leaked = PdfStreamLeakScanner.findLeakedTerms(outputPdf, verifyAbsentTerms)
        if (leaked.isNotEmpty()) {
            outputPdf.delete()
            throw SecurityException(
                "Post-Redaction-Prüfung fehlgeschlagen: $leaked weiterhin in der Ausgabe auffindbar. " +
                    "Ausgabedatei wurde gelöscht."
            )
        }

        return PdfRedactionReport(
            outputFile = outputPdf,
            outputSha256 = Sha256.ofFile(outputPdf),
            pagesProcessed = processedPages,
            stripsRendered = strips,
            regionsRedacted = redactions.size,
            optimizedForMemory = optimized,
            metadataStripped = true,
            verifiedCleanTerms = verifyAbsentTerms
        )
    }
}
