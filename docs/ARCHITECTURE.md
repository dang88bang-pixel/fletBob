# Architektur

## Prozess- und Schichtenmodell

```
app (Jetpack Compose, FLAG_SECURE, Dual-Key-Lockscreen)
 ├─ WorkbenchViewModel  – Zustand, Import, Analyse-Orchestrierung, Export
 ├─ VaultSession        – Master-Key + SQLCipher-Verbindung, prozessweit, sperrbar
 └─ AppContainer        – manuelle DI, alle Pfade im App-internen Speicher
        │
        ├── core-crypto      Argon2id + Keystore-KEK + HKDF, Biometrie-CryptoObject, .vlenc
        ├── core-database    SQLCipher 4.21.0, Repositories, Audit-Kette
        ├── bridge-hardware  USB-MSC/SAF, MTP, Nokia E72, CDC-ACM, USB-/WLAN-ADB, Shizuku
        ├── engine-forensics PDF, Archive, SQLite, Office, Metadaten, APK
        ├── engine-ai        Tesseract, PII-Checksummen, sherpa-onnx
        ├── engine-provenance Ed25519, CASE/UCO, STIX 2.1, Manifeste
        └── native-cpp       libvaultlens_native.so (libarchive 3.8.11, SHA-256, JNI)
```

Alle Bibliotheksmodule sind `android.library`-Module; `core-model` und `engine-provenance`
sind reine JVM-Module, damit ihre Logik ohne Emulator getestet werden kann.

## Datenfluss eines Imports

1. `OpenDocument`-URI → `WorkbenchViewModel.importUri`.
2. Kopie in `files/vaultlens/evidence/<timestamp>_<name>` (Original bleibt unberührt).
3. Streaming-SHA-256 beim Kopieren; sofortige Gegenprüfung der Kopie.
4. Signatur-Triage (`BinarySignatures`) → MIME, Entropie, Polyglot-/Endungs-Hinweise.
5. `EvidenceItem` + Audit-Eintrag `EVIDENCE_IMPORT` in SQLCipher.
6. Typspezifische Analyse (PDF/Office/Archiv/SQLite/Medien/APK/NBU/Imaging) → `Finding`s.
7. UI zeigt jedes Finding mit Engine und Severity; nichts wird zusammengefasst, was nicht
   in der Datenbank steht.

## PDF-Redaktion

`PdfTileRedactor` rendert jede Seite in vertikale Streifen (Pixelbudget 16 MP) über
`PdfRenderer`, überschreibt markierte Flächen mit `PorterDuff.Mode.SRC` und baut ein neues
`PdfDocument` ohne Textlayer, Annotationen, XMP oder Alt-Revisionen. Danach prüft
`PdfStreamLeakScanner` Rohbytes (Latin-1/UTF-16) **und** Flate-Streams; bei einem Treffer wird
die Ausgabedatei gelöscht und `SecurityException` geworfen.

## Schlüsselhierarchie

```
K_pass   = Argon2id(Passphrase, Salt, 64 MiB, 3 Iterationen, 1 Thread)
K_master = HKDF-SHA256(ikm = Keystore-Secret || K_pass, salt = Salt, info = "vaultlens/master/v1")
K_x      = HKDF-SHA256(K_master, salt = 0^32, info = "vaultlens/<purpose>/v1")
```

`Keystore-Secret` ist 32 zufällige Bytes, AES-256-GCM-verschlüsselt unter einem
AndroidKeyStore-Schlüssel mit `setUserAuthenticationRequired(true)`,
`setInvalidatedByBiometricEnrollment(true)` und `AUTH_BIOMETRIC_STRONG`.

## Read-Only-Garantien

- `ReadOnlyGuard` verlangt für jeden Schreibzugriff ein `WritePermit(operation, target)`,
  das nach 60 s verfällt und genau einmal gilt.
- `ReadOnlyBlockDeviceDriver` wirft bei jedem `write()` und zählt die Versuche.
- `ReadOnlyAdbPolicy` und `ReadOnlyAtCommandPolicy` verbieten Metazeichen und nicht
  allowlistete Befehle.
- Die SQLite-Forensik arbeitet auf einer Kopie inklusive `-wal`/`-shm`.

## Native Schicht

`libvaultlens_native.so` linkt libarchive 3.8.11 statisch (zlib aus dem NDK), exportiert vier
JNI-Funktionen und ist mit `-Wl,-z,max-page-size=16384` gebaut. Die Kotlin-Brücke lädt die
Library defensiv: schlägt `System.loadLibrary` fehl, bleibt die App lauffähig und meldet
`NativeArchiveBridge.versionOrError()` als Grund.
