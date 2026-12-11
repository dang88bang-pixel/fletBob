plugins {
    alias(libs.plugins.android.library)
    alias(libs.plugins.kotlin.android)
}

android {
    namespace = "dev.vaultlens.forensics"
    compileSdk = 35

    defaultConfig { minSdk = 26 }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }

    testOptions {
        unitTests.isReturnDefaultValues = true
    }
}

dependencies {
    api(project(":core-model"))
    api(project(":native-cpp"))
    implementation(libs.metadata.extractor)
    implementation(libs.apksig)
    implementation(libs.kotlinx.coroutines.android)

    testImplementation(libs.junit)
}
