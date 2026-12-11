pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
        maven {
            url = uri("https://jitpack.io")
            content {
                includeGroup("cz.adaptech.tesseract4android")
                includeGroup("com.github.mik3y")
            }
        }
    }
}

rootProject.name = "vaultlens"

include(":app")
include(":core-model")
include(":core-crypto")
include(":core-database")
include(":native-cpp")
include(":bridge-hardware")
include(":engine-forensics")
include(":engine-ai")
include(":engine-provenance")
