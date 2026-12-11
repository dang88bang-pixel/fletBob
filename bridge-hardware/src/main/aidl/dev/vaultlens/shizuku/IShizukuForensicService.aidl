// AIDL-Schnittstelle des privilegierten Shizuku-UserService.
// Bewusst nur lesende Operationen: Befehlsausführung (allowlist-geprüft),
// Pfad-Statistik und Beenden des Dienstes.
package dev.vaultlens.shizuku;

interface IShizukuForensicService {
    String runReadOnlyCommand(String command);
    String statPath(String path);
    void destroy();
}
