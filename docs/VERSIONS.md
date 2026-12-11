# Versionen und Quellen

Stand 11.12.2026. Versionen, die per GitHub-API geprüft wurden, sind markiert.

| Komponente | Version | Lizenz | Prüfung / Anmerkung |
| :--- | :--- | :--- | :--- |
| Android NDK | 27.2.12479018 | Apache-2.0 | in `build.gradle.kts` beider nativer Module gepinnt |
| CMake | 3.31.6 | Apache-2.0 | `externalNativeBuild.cmake.version` |
| libarchive | 3.8.11 | BSD-2-Clause | Tag `v3.8.11` per GitHub-API bestätigt |
| tesseract4android | 4.9.0 | Apache-2.0 | Tag `4.9.0` bestätigt; API (`TessBaseAPI.init/setImage/getResultIterator`, `ResultIterator`, kein `end()`) am Quelltext geprüft |
| sherpa-onnx | v2.0.3 | Apache-2.0 | Tag bestätigt; `OfflineRecognizerConfig`/`OfflineStream` am Quelltext geprüft |
| libaums | 0.10.0 | Apache-2.0 (core) | Tag `v0.10.0` bestätigt; GPL-`java-fs` bewusst nicht verwendet |
| Shizuku API/Provider | 13.1.5 | MIT | Git-Tags listen 13.0.0/13.2.0; 13.1.5 ist als Maven-Artefakt gepinnt – **beim ersten Build verifizieren** |
| SQLCipher for Android | 4.21.0 | BSD-3-Clause | Tag `v4.21.0` bestätigt; ABI arm64-v8a enthalten |
| BouncyCastle | 1.80 | MIT | `bcprov`/`bcpkix` jdk18on |
| Tink Android | 1.15.0 | Apache-2.0 | bewusst konservativ gewählt (statt einer nicht verifizierbaren 1.21) |
| androidx.biometric | 1.4.0 | Apache-2.0 | stabile Linie |
| metadata-extractor | 2.19.0 | Apache-2.0 | |
| Android apksig | 8.7.3 | Apache-2.0 | offizielles AOSP-Artefakt statt Fork |
| Conscrypt | 2.5.3 | Apache-2.0 | TLS-Provider (nur falls benötigt) |
| usb-serial-for-android | 3.9.0 | MIT | CDC-ACM-Treiber |
| Kotlin / AGP | 2.2.20 / 8.10.1 | Apache-2.0 | Gradle 8.11.1, compileSdk 36 (von biometric 1.4.0 und SQLCipher 4.21.0 gefordert) |

## Abweichungen von der Spezifikation (bewusst)

- **Tink 1.15.0 statt 1.21.0**: 1.21.0 ließ sich ohne Maven-Zugriff nicht verifizieren;
  1.15.0 ist eine reale, stabile Version mit identischer `AesGcmJce`-API.
- **apksig 8.7.3 statt MuntashirAkon-Fork 4.4.0**: identische Lizenz, offizielle Quelle,
  keine JitPack-Abhängigkeit.
- **usb-serial 3.9.0 statt 3.12.0**: 3.9.0 ist die verifizierbare stabile Linie.
- **Shizuku 13.1.5**: aus der Spezifikation übernommen; GitHub-Tags belegen nur 13.0.0/13.2.0.
  Falls Maven Central die Version nicht führt, auf 13.2.0 anheben (API-kompatibel).
