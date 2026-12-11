# VaultLens – Release-Härtung

# JNI: Namen der nativen Brücke nicht verändern
-keep class dev.vaultlens.nativebridge.NativeArchiveBridge { *; }
-keepclasseswithmembernames class * { native <methods>; }

# Shizuku AIDL-UserService muss reflektiv instanziierbar bleiben
-keep class dev.vaultlens.shizuku.ShizukuForensicUserService { *; }
-keep class dev.vaultlens.shizuku.IShizukuForensicService$Stub { *; }
-keep interface dev.vaultlens.shizuku.IShizukuForensicService { *; }

# sherpa-onnx JNI nutzt reflektive Klassen-/Feldnamen
-keep class com.k2fsa.sherpa.onnx.** { *; }

# Tesseract JNI
-keep class com.googlecode.tesseract.android.** { *; }

# BouncyCastle-Provider
-keep class org.bouncycastle.jcajce.provider.** { *; }

-dontwarn org.bouncycastle.**
-dontwarn com.google.crypto.tink.**
