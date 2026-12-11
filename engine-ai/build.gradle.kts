plugins {
    alias(libs.plugins.android.library)
    alias(libs.plugins.kotlin.android)
}

android {
    namespace = "dev.vaultlens.ai"
    compileSdk = 36

    defaultConfig {
        minSdk = 26
        ndk {
            abiFilters += listOf("arm64-v8a")
        }
    }

    sourceSets {
        getByName("main") {
            // sherpa-onnx v2.0.3: Kotlin-API + arm64-v8a JNI-Library aus fetch_native_deps.sh
            java.srcDirs("third_party/sherpa-onnx/kotlin-api")
            jniLibs.srcDirs("third_party/sherpa-onnx/jniLibs")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
}

dependencies {
    api(project(":core-model"))
    api(project(":engine-forensics"))
    implementation(libs.tesseract4android)
    implementation(libs.kotlinx.coroutines.android)

    testImplementation(libs.junit)
}
