package dev.vaultlens.ai

import com.k2fsa.sherpa.onnx.FeatureConfig
import com.k2fsa.sherpa.onnx.OfflineModelConfig
import com.k2fsa.sherpa.onnx.OfflineRecognizer
import com.k2fsa.sherpa.onnx.OfflineRecognizerConfig
import com.k2fsa.sherpa.onnx.OfflineWhisperModelConfig
import java.io.File

/**
 * Offline-Spracherkennung über sherpa-onnx v2.0.3 (Apache-2.0).
 *
 * Die Engine nutzt ein Whisper-Modell (encoder/decoder ONNX + tokens.txt) aus
 * dem lokalen Dateisystem. Es werden keine Modelle automatisch nachgeladen und
 * keine Audiodaten übertragen. Threads sind standardmäßig auf 2 begrenzt
 * (Exynos 9820 / Galaxy S10 – Überhitzungsschutz).
 */
class SherpaOnnxAudioEngine(private val modelDir: File) {

    data class ModelFiles(val encoder: File, val decoder: File, val tokens: File)

    data class Transcript(
        val text: String,
        val language: String,
        val durationMs: Long,
        val sampleCount: Int,
        val modelName: String
    )

    private val decoder = PcmAudioDecoder()

    /** Erkennt Whisper-Modelle im Modellverzeichnis (Namensschema sherpa-onnx-whisper-*). */
    fun detectModelFiles(): ModelFiles? {
        if (!modelDir.isDirectory) return null
        val files = modelDir.listFiles()?.filter { it.isFile } ?: return null
        val encoder = files.firstOrNull { it.name.contains("encoder") && it.extension == "onnx" }
        val modelDecoder = files.firstOrNull { it.name.contains("decoder") && it.extension == "onnx" }
        val tokens = files.firstOrNull { it.name == "tokens.txt" }
        return if (encoder != null && modelDecoder != null && tokens != null) {
            ModelFiles(encoder, modelDecoder, tokens)
        } else {
            null
        }
    }

    fun isReady(): Boolean = detectModelFiles() != null

    fun missingReason(): String? {
        if (!modelDir.isDirectory) {
            return "sherpa-onnx-Modellverzeichnis fehlt: ${modelDir.absolutePath}. " +
                "Whisper-ONNX-Modell (encoder.onnx, decoder.onnx, tokens.txt) importieren."
        }
        val files = detectModelFiles()
        return if (files == null) {
            "Im Modellverzeichnis fehlen encoder*.onnx, decoder*.onnx oder tokens.txt."
        } else null
    }

    fun transcribe(
        audioFile: File,
        language: String = "de",
        numThreads: Int = 2
    ): Transcript {
        val model = detectModelFiles() ?: throw IllegalStateException(missingReason() ?: "Modell unvollständig.")
        val decoded = decoder.decodeToMono16k(audioFile)
        require(decoded.samples.isNotEmpty()) { "Audiodatei enthält keine dekodierbaren Samples." }

        val config = OfflineRecognizerConfig(
            featConfig = FeatureConfig(sampleRate = 16_000, featureDim = 80),
            modelConfig = OfflineModelConfig(
                whisper = OfflineWhisperModelConfig(
                    encoder = model.encoder.absolutePath,
                    decoder = model.decoder.absolutePath,
                    language = language,
                    task = "transcribe"
                ),
                tokens = model.tokens.absolutePath,
                numThreads = numThreads.coerceIn(1, 4),
                debug = false,
                provider = "cpu"
            ),
            decodingMethod = "greedy_search"
        )

        val recognizer = try {
            OfflineRecognizer(config = config)
        } catch (t: Throwable) {
            throw IllegalStateException(
                "sherpa-onnx-JNI nicht verfügbar (${t.message}). Modelle bleiben ungenutzt; " +
                    "die Funktion ist ohne native Bibliothek deaktiviert.",
                t
            )
        }
        try {
            val stream = recognizer.createStream()
            try {
                stream.acceptWaveform(decoded.samples, 16_000)
                recognizer.decode(stream)
                val result = recognizer.getResult(stream)
                return Transcript(
                    text = result.text,
                    language = language,
                    durationMs = decoded.durationMs,
                    sampleCount = decoded.samples.size,
                    modelName = modelDir.name
                )
            } finally {
                stream.release()
            }
        } finally {
            recognizer.release()
        }
    }
}
