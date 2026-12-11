package dev.vaultlens.ai

import android.media.MediaCodec
import android.media.MediaExtractor
import android.media.MediaFormat
import java.io.File
import java.nio.ByteOrder
import kotlin.math.roundToInt

/**
 * Dekodiert Audiodateien (WAV, MP3, M4A/AAC, OGG/Opus, FLAC – je nach
 * Plattform-Codec) über MediaExtractor/MediaCodec zu mono Float-PCM und
 * resampelt linear auf 16 kHz (Sherpa-ONNX-Eingangsformat).
 *
 * Die Dekodierung ist strikt lokal; es werden keine Netzwerkpfade verwendet.
 */
class PcmAudioDecoder {

    data class DecodedAudio(
        val samples: FloatArray,
        val sourceSampleRate: Int,
        val sourceChannels: Int,
        val durationMs: Long
    )

    fun decodeToMono16k(file: File, targetRate: Int = 16_000): DecodedAudio {
        require(file.isFile) { "Audiodatei fehlt: ${file.absolutePath}" }
        val extractor = MediaExtractor()
        var codec: MediaCodec? = null
        try {
            extractor.setDataSource(file.absolutePath)
            val trackIndex = (0 until extractor.trackCount).firstOrNull { index ->
                extractor.getTrackFormat(index).getString(MediaFormat.KEY_MIME)
                    ?.startsWith("audio/") == true
            } ?: throw IllegalArgumentException("Keine Audiospur in ${file.name} gefunden.")

            extractor.selectTrack(trackIndex)
            val format = extractor.getTrackFormat(trackIndex)
            val mime = format.getString(MediaFormat.KEY_MIME)
                ?: throw IllegalArgumentException("Audiospur ohne MIME-Typ.")
            val sourceRate = format.getInteger(MediaFormat.KEY_SAMPLE_RATE)
            val channels = format.getInteger(MediaFormat.KEY_CHANNEL_COUNT)

            codec = MediaCodec.createDecoderByType(mime)
            codec.configure(format, null, null, 0)
            codec.start()

            val output = ArrayList<Float>(sourceRate * 4)
            val info = MediaCodec.BufferInfo()
            var inputDone = false
            var outputDone = false

            while (!outputDone) {
                if (!inputDone) {
                    val inputIndex = codec.dequeueInputBuffer(10_000)
                    if (inputIndex >= 0) {
                        val buffer = codec.getInputBuffer(inputIndex)
                            ?: throw IllegalStateException("Decoder lieferte keinen Input-Buffer.")
                        val sampleSize = extractor.readSampleData(buffer, 0)
                        if (sampleSize < 0) {
                            codec.queueInputBuffer(inputIndex, 0, 0, 0, MediaCodec.BUFFER_FLAG_END_OF_STREAM)
                            inputDone = true
                        } else {
                            codec.queueInputBuffer(inputIndex, 0, sampleSize, extractor.sampleTime, 0)
                            extractor.advance()
                        }
                    }
                }

                when (val outputIndex = codec.dequeueOutputBuffer(info, 10_000)) {
                    MediaCodec.INFO_TRY_AGAIN_LATER -> Unit
                    MediaCodec.INFO_OUTPUT_FORMAT_CHANGED -> Unit
                    else -> if (outputIndex >= 0) {
                        val buffer = codec.getOutputBuffer(outputIndex)
                        if (buffer != null && info.size > 0) {
                            buffer.position(info.offset)
                            buffer.limit(info.offset + info.size)
                            val shorts = buffer.order(ByteOrder.LITTLE_ENDIAN).asShortBuffer()
                            val frameCount = shorts.remaining() / channels
                            for (frame in 0 until frameCount) {
                                var sum = 0f
                                for (channel in 0 until channels) {
                                    sum += shorts.get(frame * channels + channel) / 32768f
                                }
                                output.add(sum / channels)
                            }
                        }
                        codec.releaseOutputBuffer(outputIndex, false)
                        if (info.flags and MediaCodec.BUFFER_FLAG_END_OF_STREAM != 0) outputDone = true
                    } else {
                        // INFO_OUTPUT_BUFFERS_CHANGED wird auf API 21+ nicht mehr verwendet.
                        Unit
                    }
                }
            }

            val resampled = resample(output.toFloatArray(), sourceRate, targetRate)
            val duration = if (sourceRate > 0) output.size * 1000L / sourceRate else 0L
            return DecodedAudio(resampled, sourceRate, channels, duration)
        } finally {
            runCatching { codec?.stop() }
            runCatching { codec?.release() }
            runCatching { extractor.release() }
        }
    }

    /** Lineare Interpolation – für Spracherkennung ausreichend, transparent dokumentiert. */
    fun resample(input: FloatArray, sourceRate: Int, targetRate: Int): FloatArray {
        if (sourceRate <= 0 || targetRate <= 0 || input.isEmpty()) return FloatArray(0)
        if (sourceRate == targetRate) return input
        val outputLength = (input.size.toLong() * targetRate / sourceRate).toInt().coerceAtLeast(1)
        val out = FloatArray(outputLength)
        val step = sourceRate.toDouble() / targetRate.toDouble()
        for (index in out.indices) {
            val position = index * step
            val left = position.toInt().coerceIn(0, input.size - 1)
            val right = (left + 1).coerceAtMost(input.size - 1)
            val fraction = (position - left).toFloat()
            out[index] = input[left] * (1f - fraction) + input[right] * fraction
        }
        return out
    }

    fun durationFromSamples(samples: Int, sampleRate: Int): Long =
        if (sampleRate <= 0) 0L else (samples.toLong() * 1000L / sampleRate)

    fun peakAmplitude(samples: FloatArray): Float {
        var peak = 0f
        for (sample in samples) {
            val value = kotlin.math.abs(sample)
            if (value > peak) peak = value
        }
        return peak
    }

    fun normalize(samples: FloatArray, targetPeak: Float = 0.95f): FloatArray {
        val peak = peakAmplitude(samples)
        if (peak <= 0.0001f) return samples
        val factor = targetPeak / peak
        return FloatArray(samples.size) { (samples[it] * factor).coerceIn(-1f, 1f) }
    }

    fun toPcm16(samples: FloatArray): ShortArray =
        ShortArray(samples.size) { (samples[it].coerceIn(-1f, 1f) * 32767f).roundToInt().toShort() }
}
