# Testplan

## Automatisierte JVM-Tests (`gradle testDebugUnitTest`)

| Modul | Test | Prüft |
| :--- | :--- | :--- |
| core-model | `AuditChainTest` | Verkettung, Manipulationserkennung, Lücken, Feldgrenzen, JSONL-Roundtrip |
| core-model | `ReadOnlyGuardTest` | Permit-Pflicht, Einmaligkeit, Zielbindung, Ablauf, Beweismittel-Sperre |
| core-model | `EntropyTest` | Entropie-Grenzen, Klassifikation, SHA-256-Vektor (`abc`) |
| core-crypto | `ChunkedFileCipherTest` | Roundtrip an Chunk-Grenzen, Tamper, Truncation, falscher Schlüssel, Magic |
| bridge-hardware | `AdbKeyStoreTest` | 524-Byte-Public-Key-Format, Modulus-Roundtrip, AUTH-Signatur, Header-Magic, Policies |
| bridge-hardware | `NokiaNbuParserTest` | vCard/vMsg/vCalendar-Extraktion, fehlende Signatur |
| engine-forensics | `PdfStreamLeakScannerTest` | Treffer in Flate-Streams und Rohbytes, saubere Datei, Streamgrenzen |
| engine-forensics | `BinarySignaturesTest` | PDF-Erkennung, Endungs-Mismatch, Polyglot, SQLite-Header |
| engine-forensics | `MetadataForensicsTest` | DQT-Parsing, EOI-Overlay, Tabellenvergleich |
| engine-ai | `PiiDetectorTest` | IBAN Mod-97, Luhn, ISO 7064, E-Mail/IPv4, Overlap-Auflösung, Maskierung |
| engine-provenance | `ProvenanceTest` | Ed25519 Sign/Verify, Determinismus, Export-Artefakte, Abbruch bei defekter Kette |

## Manuell / auf Gerät (S9-Diagnose)

1. Tresor einrichten → App neu starten → mit Biometrie + Passphrase entsperren.
2. Falsche Passphrase → Entsperrung schlägt fehl, Tresor bleibt zu, Audit-Eintrag fehlt.
3. PDF mit Text importieren → analysieren → Rechteck über Namen ziehen → redigieren →
   Negativtest mit dem Namen als Begriff bestehen; Ausgabe in einem PDF-Viewer prüfen
   (kein markierbarer Text mehr).
4. PDF mit `/JavaScript` importieren → Finding `KRITISCH` sichtbar.
5. USB-Stick (FAT32) anschließen → Freigabe → Volume-Info; Datei kopieren → Hash prüfen.
6. Nokia E72 im MSC-Modus → Volume; im CDC-ACM-Modus → AT-Diagnose; `.nbu` importieren →
   vCard-/vMsg-Zählung.
7. SQLite-Datei mit `-wal` importieren → WAL-Frames und Freelist-Strings sichtbar.
8. DOCX mit Track-Changes und verstecktem Blatt importieren → Findings.
9. Export ausführen → Manifest, `.sig`, `.pub`, `.uco.json`, `.stix.json`, `.audit.jsonl`
   erzeugen; Signatur mit unabhängigem Ed25519-Werkzeug prüfen.
10. Audit-JSONL von Hand manipulieren → Diagnose meldet `MANIPULIERT`.

## Nicht abgedeckt

- Emulator-/KVM-Instrumentationstests (kein SDK in der Build-Umgebung).
- Reale Hardware-Abnahme (Galaxy S10, Nokia E72, Nokia N72, Honeywell CT45 XP).
- Lasttests für Multi-GB-Abbilder.
