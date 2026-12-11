# APK beziehen, prüfen und installieren

## Woher?

Jeder erfolgreiche Lauf der CI (`.github/workflows/ci-compile.yml`) erzeugt eine
geprüfte APK. Zwei Wege:

1. **Release** (dauerhaft, empfohlen): `https://github.com/dang88bang-pixel/fletBob/releases`
   – die Datei `vaultlens-<lauf>.apk` samt `.apk.sha256` herunterladen.
2. **Actions-Artefakt**: im Lauf `Build & Diagnose` unter *Artifacts* → `vaultlens-apk`
   (enthält `dist_verified/` mit APK, SHA-256, `apk-signature.txt` und `jni-symbols.txt`).

Es handelt sich um den **Standard-Flavor in Debug-Signatur** für `arm64-v8a`
(Galaxy S10). Debug-Signatur heißt: installierbar per Sideload, nicht über den Play Store.
Es sind keine Zugangsdaten, Schlüssel oder Modelldateien in der APK enthalten.

## Installation auf dem Galaxy S10 (SM-G973F/DS, Android 12)

1. APK per USB/SAF auf das Gerät kopieren (z. B. `Download/vaultlens.apk`).
2. „Unbekannte Apps installieren“ für den verwendeten Dateimanager erlauben.
3. APK antippen → installieren.
4. Beim ersten Start: Biometrie einrichten (Fingerabdruck) und eine Passphrase vergeben.
   Der Tresor lässt sich nur mit **beidem** öffnen (Dual-Key).

## Integrität prüfen

```bash
sha256sum -c vaultlens-<lauf>.apk.sha256
apksigner verify --print-certs vaultlens-<lauf>.apk
```

## Was beim ersten Start zu erwarten ist

- Die Oberfläche startet im Sperrbildschirm; ohne Biometrie + Passphrase kein Zugriff.
- Unter *Export → Diagnose* zeigt die App, was auf dem Gerät tatsächlich verfügbar ist:
  native libarchive-Bibliothek, Tesseract-Modelle, sherpa-onnx-Modelle, ADB-Schlüssel,
  Audit-Kette. Fehlt etwas, steht dort der konkrete Grund (z. B. „Modelle nicht installiert“).
- OCR und Spracherkennung sind erst nutzbar, wenn die Modelldateien im App-Tresor liegen
  (`/data/data/dev.vaultlens/files/vaultlens/models/...`). Die App lädt bewusst nichts
  automatisch nach.
- Der USB-Zugriff fragt beim Anstecken nach der Systemfreigabe (USB-Host).

## Bekannte Grenzen dieses Builds

- Debug-Signatur (kein Play-Store-Upload, kein Upgrade über eine Release-Signatur hinweg).
- Nur `arm64-v8a`; auf x86-Emulatoren nicht installierbar.
- AFF4/`.ab`, YARA, Bitcoin-Recovery und der Gate-Hub-Prozess sind nicht enthalten
  (siehe `docs/IMPLEMENTATION_STATUS.md`).
