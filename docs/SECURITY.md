# Sicherheitsmodell und Bedrohungsgrenzen

## Schutzziele

1. **Integrität der Beweismittel**: Dateien werden nur kopiert und gelesen; jede Kopie wird
   unmittelbar nach dem Schreiben erneut gehasht.
2. **Vertraulichkeit der Funde**: Fall-DB ist AES-256-verschlüsselt (SQLCipher), Secrets
   zusätzlich über Tink AES-256-GCM, große Dateien als `.vlenc`-Chunked-AEAD.
3. **Nachvollziehbarkeit**: SHA-256-verkettetes Audit-Log (DB und JSONL), signierte
   Manifeste mit Ed25519.
4. **Kein stilles Scheitern**: Fehlt eine Voraussetzung, wird die Funktion deaktiviert und
   der Grund angezeigt (Native-Library, OCR-Modell, ASR-Modell, Shizuku, Biometrie).

## Dual-Key und Biometrie

- Der Keystore-Schlüssel ist an `AUTH_BIOMETRIC_STRONG` gebunden, gilt pro Operation
  (Gültigkeit 0) und wird bei Änderung der Biometrie invalidiert.
- Der Master-Key entsteht erst nach erfolgreicher Biometrie **und** Argon2id-Berechnung.
- Passphrase wird als `CharArray` gehalten und nach Gebrauch genullt; sie wird weder
  protokolliert noch gehasht gespeichert.
- Ein `KeyPermanentlyInvalidatedException` führt zu einer klaren Fehlermeldung; die
  Wiederherstellung erfordert das bewusste Zurücksetzen des Tresors.

## Was dieser Stand nicht leistet

- **Kein Hardware-Write-Blocker.** Der Block-Treiber-Dekorator schützt die Zugriffe, die
  VaultLens selbst ausführt. Ein Kernel-Auto-Mount kann ein Medium weiterhin beschreiben.
  Konsequenz: Imaging-First-Workflow.
- **Kein Schutz gegen gerootete Geräte / Speicherforensik am laufenden Gerät.** Wer den
  Prozessspeicher auslesen kann, sieht den Master-Key, solange der Tresor offen ist.
- **Keine sichere Löschung auf Flash.** `SecureWipe` überschreibt best effort; auf FTL/TRIM
  ist physische Löschung nicht garantierbar. Kryptografische Vernichtung (Schlüssel
  verwerfen) ist der belastbare Weg.
- **Keine Pairing-Implementierung für Android 11+ WLAN-ADB.** TLS-ADB akzeptiert nur ein
  vom Nutzer gepinntes Serverzertifikat; TOFU ohne Pin wird verweigert.
- **Kein Netzwerk-Hardening für den Gate-Hub**, weil dieses Modul nicht Teil des Stands ist.

## Berechtigungen

`USE_BIOMETRIC`, `INTERNET`, `ACCESS_NETWORK_STATE`, `ACCESS_WIFI_STATE`. Kein
`MANAGE_EXTERNAL_STORAGE`, kein Standort, keine Kontakte, keine SMS. Das APK-Gate bricht ab,
wenn eines dieser Muster im Build erscheint.
