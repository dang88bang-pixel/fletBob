# VaultLens

**Offline-Forensik-, Dokumentenanalyse- und Redaktions-Workbench für Android.**
Zielgerät: Samsung Galaxy S10 Duos (`SM-G973F/DS`, Android 12 / API 31, `arm64-v8a`).
Forensik-Zielprofil: Nokia E72 (Symbian S60v3 FP2, USB VID `0x0421`).

Kein Cloud-Zwang, keine Telemetrie, keine Netzwerkpflicht. Jeder sichtbare Wert stammt aus
einer echten Analyse, einem System-API-Aufruf oder einer Datei – fehlt eine Voraussetzung
(z. B. ein OCR-Modell), wird die Funktion **sichtbar deaktiviert** und der Grund benannt.

## Was dieses Repository enthält

| Modul | Inhalt |
| :--- | :--- |
| `core-model` | Domänenmodelle, Read-Only-Guard mit Einmal-Permits, SHA-256, Audit-Hash-Kette (JSONL), Shannon-Entropie |
| `core-crypto` | Dual-Key-Ableitung (`Argon2id` + Android-Keystore-KEK + HKDF-SHA256), Biometrie-`CryptoObject`, `.vlenc`-Chunked-AEAD, Panic-Flow |
| `core-database` | SQLCipher-4.21.0-Falldatenbank (AES-256), Schema, Repositories, persistente Audit-Kette |
| `native-cpp` | `libvaultlens_native.so` (libarchive 3.8.11, JNI, Zip-Bomb-/Traversal-Schutz, natives SHA-256) + Kotlin-Brücke |
| `bridge-hardware` | USB-MSC (libaums, Read-Only-Blocker), SAF-Fallback, MTP/Nokia-E72, `.nbu`-Carver, CDC-ACM-AT-Policy, USB-ADB, WLAN-ADB, Shizuku |
| `engine-forensics` | PDF-Tiefenanalyse, Tile-Redaction mit Post-Redaction-Negativtest, Archiv-Rekursion, SQLite/Freelist/WAL, OOXML/OLE2 (eigener CFB-Parser), Metadaten/DQT, apksig |
| `engine-ai` | Tesseract 4.9.0 (Modelle nur mit SHA-256-Prüfung), PII-Checksummen (IBAN/Luhn/ISO 7064), sherpa-onnx v2.0.3 + PCM-Decoder |
| `engine-provenance` | Streaming-Hashes, Ed25519-Signatur, CASE/UCO- und STIX-2.1-Export, Audit-Manifest |
| `app` | Jetpack Compose UI (Fälle, Geräte, Analyse, PDF-Editor, Export/Diagnose), Dual-Key-Lockscreen, `FLAG_SECURE` |

## Build

Voraussetzungen: JDK 17, Android SDK 35, NDK `27.2.12479018`, CMake `3.31.6`.

```bash
bash scripts/fetch_native_deps.sh          # libarchive 3.8.11 + sherpa-onnx v2.0.3 (arm64-v8a)
gradle :app:assembleStandardDebug           # ohne Wrapper; alternativ ./gradlew nach `gradle wrapper`
gradle testDebugUnitTest                    # JVM-Tests (Audit, Krypto, ADB, NBU, PDF-Leak, DQT, PII, Provenance)
bash scripts/verify_apk_gate.sh 1           # Binär-, JNI-, 16-KB-, Permission- & Signatur-Gate
bash scripts/ci_build_all.sh                # kompletter CI-Lauf (Kompilieren, Tests, APK, Gate)
```

**Status:** Der Build ist in GitHub Actions grün – inklusive Unit-Tests, `assembleStandardDebug`
und bestandenem APK-Gate. Fertige APK: siehe *Releases* im Repository, Details in
`docs/APK.md` (Installation, SHA-256-Prüfung, Erwartungen beim ersten Start).

Release-Signatur ausschließlich über Umgebungsvariablen (`VAULTLENS_KEYSTORE_PATH`,
`VAULTLENS_STORE_PASSWORD`, `VAULTLENS_KEY_ALIAS`, `VAULTLENS_KEY_PASSWORD`); es liegen
keine Schlüssel im Repository.

## Sicherheitsmodell in einem Absatz

Beweismittel werden nie beschrieben: Import bedeutet Kopie + Hash + Analyse auf der Kopie.
Schreibzugriffe auf abgeleitete Artefakte benötigen ein zweckgebundenes Einmal-Permit
(`operation` + `target` + 60 s), das nur aus einer erfolgreichen Biometrie mit
Hardware-`CryptoObject` entsteht. Der Master-Key ist `HKDF-SHA256(Keystore-Secret || Argon2id(Passphrase))`
– fällt einer der beiden Faktoren aus, bleibt der Tresor zu. Die Audit-Kette verkettet jeden
Eintrag per SHA-256 mit seinem Vorgänger; eine Manipulation wird beim nächsten Lesen erkannt.

## Bewusste Grenzen (vollständig in `docs/IMPLEMENTATION_STATUS.md`)

- Kein File-Carving auf FBE-verschlüsseltem Android-Internspeicher – dort gibt es keine
  wiederherstellbaren Dateifragmente, das wird auch nicht behauptet.
- Software-Write-Blocker ersetzt keinen Hardware-Blocker gegen Kernel-Auto-Mounts.
- `adb pair` (SPAKE2) ist nicht implementiert (Lizenzvorgabe); WLAN-ADB unterstützt
  klassisches `adb tcpip` und TLS-ADB mit **gepinntem** Serverzertifikat.
- AFF4 und Android-`.ab` werden erkannt und gehasht, aber nicht vollständig dekodiert.
- Bitcoin-/Krypto-Selbstrecovery (M5) und das isolierte Gate-Hub-Modul (M6) sind **nicht**
  Teil dieses Stands; es gibt dafür keine Platzhalterklassen.

## Dokumentation

| Datei | Inhalt |
| :--- | :--- |
| `docs/ARCHITECTURE.md` | Schichten, Import-Datenfluss, PDF-Redaktion, Schlüsselhierarchie |
| `docs/IMPLEMENTATION_STATUS.md` | Was implementiert ist – und was ausdrücklich nicht |
| `docs/VERSIONS.md` | Versionen, Lizenzen, verifizierte Upstream-Tags, Abweichungen |
| `docs/SECURITY.md` | Schutzziele, Bedrohungsgrenzen, was der Stand nicht leistet |
| `docs/TESTPLAN.md` | Automatisierte Tests und manuelle Geräteabnahme |

## Lizenz

Apache-2.0 für den VaultLens-Code. Eingebundene Drittkomponenten: BSD-2-Clause (libarchive),
Apache-2.0 (libaums core, Tesseract4Android, sherpa-onnx, SQLCipher-Android, apksig,
metadata-extractor, AndroidX, Ktor-frei), MIT (Shizuku-API, BouncyCastle), BSD-3-Clause
(SQLCipher). Keine GPL-/AGPL-/LGPL-Bibliothek im Standard-Build.
