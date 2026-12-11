# Implementierungsstatus (Stand 11.12.2026)

Diese Datei beschreibt **nur, was im Repository tatsächlich vorhanden ist**. Es gibt keine
Platzhalterklassen und keine vorgetäuschten Funktionen.

## Vollständig implementiert

### Fundament (M1)
- Multi-Modul-Gradle mit Version-Catalog (`gradle/libs.versions.toml`), Java 17, `compileSdk 35`.
- Dual-Key-Ableitung (Argon2id via BouncyCastle, HKDF-SHA256, Keystore-KEK AES-256-GCM).
- Biometrie mit Hardware-`CryptoObject` inkl. Lockout-/Invalidierungsbehandlung.
- SQLCipher-4.21.0-Datenbank mit Schema (Fälle, Beweismittel, Findings, Redaction-Jobs,
  Provenance, Audit-Kette) und Repositories.
- SHA-256-verkettetes Audit-Log als JSONL mit Verifikation beim Laden und bei jedem Append.
- Read-Only-Guard mit Einmal-Permits, Panik-Flow (nicht-destruktiv als Standard).

### Native Engine (M2, Teilmenge)
- `libvaultlens_native.so`: libarchive 3.8.11 statisch, 16-KB-Alignment, JNI für
  Version, Listing, sichere Extraktion (Traversal-, Symlink-, Größenlimits) und natives
  Streaming-SHA-256 (eigene RFC-6234-Implementierung).
- `scripts/fetch_native_deps.sh` mit optionalem SHA-256-Pinning.
- `scripts/verify_apk_gate.sh` prüft `.so`-Dateien, JNI-Symbole, 16-KB-Alignment,
  Berechtigungen und Signatur.

### Hardware-Brücken (M3, Teilmenge)
- USB-MSC über libaums 0.10.0 hinter `ReadOnlyBlockDeviceDriver` inkl. SAF-Fallback.
- MTP read-only, Nokia-E72-Moduserkennung (VID `0x0421`) und `.nbu`-Carver (vCard/vMsg/
  vCalendar/JPEG-Signaturen).
- CDC-ACM-AT-Diagnose mit Allowlist.
- USB-ADB (Protokoll, 2048-Bit-RSA im exakten 524-Byte-Android-Format, Read-Only-Policy).
- WLAN-ADB: klassisches TCP-ADB und TLS-ADB mit **gepinntem** Serverzertifikat.
- Shizuku-UserService (AIDL) mit Read-Only-Policy und Status-/Berechtigungsfluss.
- Imaging-Brücke: `.dd`/`.raw` inkl. MBR/GPT-Hinweisen; AFF4/`.ab` werden erkannt und
  ausdrücklich als nicht dekodierbar gemeldet.

### Analyse (M4, Teilmenge)
- PDF-Tiefenanalyse (Flags, Metadaten, URIs, Incremental Updates).
- PDF-Redaktion mit Streifen-Rendering, Negativtest über Rohbytes und Flate-Streams.
- Archiv-Rekursion mit Zip-Bomb-, Traversal-, Symlink- und Verschlüsselungsmeldung.
- SQLite: Header, Integrität, Schema, Freelist-Carving, WAL-Frame-Analyse.
- Office: OOXML (Makros, Track-Changes, versteckte Blätter, externe Reles, Embeds) und
  Legacy-OLE2 über einen eigenen CFB-Parser (DIFAT/FAT/Mini-FAT/Directory-Kette).
- Metadaten (metadata-extractor) inkl. DQT-Tabellen und EOI-Overlay.
- APK-Signaturprüfung (apksig, v1/v2/v3, Zertifikats-Fingerprints).
- Tesseract-OCR mit SHA-256-geprüften Modellen und Wort-Bounding-Boxes.
- PII-Erkennung mit Prüfziffern (IBAN Mod-97, Luhn, ISO 7064 Mod 11,10) plus E-Mail/Telefon/
  IPv4/JWT/BIC und Planer für Redaktionsflächen.
- sherpa-onnx-Anbindung (Whisper-ONNX) mit MediaExtractor/MediaCodec-Decoder und
  linearem Resampling auf 16 kHz.

### Provenance (Teilmenge von M5)
- Streaming-Hashes, Ed25519-Signatur (deterministisch aus 32-Byte-Seed), signierte
  Manifeste, Audit-JSONL, CASE/UCO-Zusammenfassung, STIX-2.1-Bundle.

### App (Teilmenge von M6)
- Compose-UI mit `FLAG_SECURE`, Dual-Key-Lockscreen, Fälle, Geräte, Analyse, PDF-Editor
  (Ziehen = Rechteck), Export und On-Device-Diagnose (S9).
- Zwei Build-Flavors (`standard`, `sideloadFull`), Keystore-Signatur über Umgebungsvariablen.

## Nicht implementiert (bewusst, ohne Platzhalter)

| Bereich | Status / Begründung |
| :--- | :--- |
| Bitcoin-Selbstrecovery (M5: BIP-39/SLIP-39, MiniKeys, `mkey`/`ckey`-Carving, BDK) | Nicht enthalten. Eine halbierte Wortlisten-/Carving-Implementierung wäre irreführend; das Modul fehlt vollständig statt oberflächlich zu existieren. |
| Gate-Hub-Prozess (M6) | Nicht enthalten. Ohne eigenen Prozess, Ktor und Tailscale-Härtung wäre die Isolation nicht belegbar. |
| YARA (`libyara`), zxing-cpp, libtsk, Rust-JNI | Nicht eingebunden. Die nativen Quellen sind nicht Teil des Builds; es gibt keine Attrappen. |
| SPAKE2-Pairing (`adb pair`) | Nicht implementiert (LGPL-3.0-Vorgabe). UI/Code verweisen auf das einmalige Pairing in den Android-Entwickleroptionen. |
| AFF4- und `.ab`-Dekodierung | Erkennung + Hash + explizite Limitierungsmeldung, keine Dekodierung. |
| Freelist-Datensatzrekonstruktion (sqlite4n6) | Nur String-Carving aus Freelist/WAL, keine Tabellen-Rekonstruktion – als solche gekennzeichnet. |
| RFC-3161 / OpenTimestamps | Nicht implementiert; Manifest-Signatur ist lokal und unabhängig prüfbar. |

## Build- und Teststatus (CI, 11.12.2026)

Der vollständige Build läuft in GitHub Actions und ist **grün**:

- Kompilierung aller 9 Module (`:app:compileStandardDebugKotlin`) erfolgreich.
- JVM-Unit-Tests aller Module erfolgreich (core-model, core-crypto, bridge-hardware,
  engine-forensics, engine-ai, engine-provenance).
- `assembleStandardDebug` erzeugt `app-standard-debug.apk` (arm64-v8a).
- `scripts/verify_apk_gate.sh` besteht: `libvaultlens_native.so` und
  `libsherpa-onnx-jni.so` enthalten, alle vier JNI-Symbole vorhanden,
  `zipalign -P 16` erfüllt, Least-Privilege-Berechtigungen, Signatur gültig.

Dabei gefundene und behobene Fehler (nur durch echte Kompilierung sichtbar):

1. `Json.build`/`arrayBuild` setzten keine äußeren Klammern – jedes Audit-JSONL war
   unparsebar, wodurch die Kette faktisch immer wieder bei Sequenz 1 begann.
2. `.vlenc`-Terminator wurde beim Entschlüsseln nie erkannt (`AEADBadTagException` bei
   jeder Datei, auch bei leeren).
3. Kotlin-Metadaten von `androidx.biometric 1.4.0`/`sqlcipher 4.21.0` verlangten
   Kotlin 2.2 und `compileSdk 36`/AGP ≥ 8.9.1.
4. Namenskollision `Ed25519Signer` (eigene Klasse vs. BouncyCastle), apksig-API
   (`signerCertificates` statt `signers`), Tink-`AesGcmJce` nicht verfügbar →
   AES-GCM direkt über JCE.
5. libaums: `BlockDeviceDriver.blocks` fehlte, doppelter Companion, `MtpConstants.FORMAT_ANY`
   existiert nicht.
6. CMake-Pfad zu libarchive zeigte eine Ebene zu hoch.

## Was weiterhin nur auf echter Hardware belegbar ist

Emulator-/Gerätetests (USB-OTG mit Nokia E72, Biometrie-Prompt, PDF-Rendering auf dem S10)
lassen sich in CI nicht ausführen. Die App deaktiviert fehlende Voraussetzungen sichtbar
und nennt den Grund in der On-Device-Diagnose.
