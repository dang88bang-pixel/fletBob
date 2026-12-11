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

## Was noch verifiziert werden muss

Die Builds wurden in dieser Umgebung **nicht** ausgeführt (kein JDK, kein Android-SDK, kein
NDK). Erwartete erste Fehlerquellen bei einem echten Build:

1. Auflösbarkeit der in `libs.versions.toml` gepinnten Versionen (siehe `docs/VERSIONS.md`).
2. sherpa-onnx-Kotlin-API-Pfad nach `fetch_native_deps.sh` (`engine-ai/third_party/...`).
3. libarchive-CMake-Zielname (`archive_static` vs. `archive`) – im CMake bereits abgefangen.
4. Gerätespezifische libaums-Verhalten (SCSI-Timeouts) – SAF-Fallback ist vorhanden.
