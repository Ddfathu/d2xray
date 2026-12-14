plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.d2xray.app"
    compileSdk = 34

    defaultConfig {
        applicationId = "com.d2xray.app"
        minSdk = 26
        targetSdk = 34
        versionCode = 35
        versionName = "0.4.7"
    }

    // Release signing is ENV-DRIVEN: CI decodes the release keystore from a
    // secret and sets KEYSTORE_FILE / KEYSTORE_PASSWORD / KEY_ALIAS /
    // KEY_PASSWORD for the assembleRelease run, so release APKs carry a
    // PERMANENT signature and install as updates over older installs. With
    // the env vars absent (local builds, JVM harness), release stays
    // unsigned exactly as before. Never commit a keystore or a password.
    val keystoreFile = System.getenv("KEYSTORE_FILE")
    val hasReleaseKey = !keystoreFile.isNullOrBlank() && file(keystoreFile).exists()
    if (hasReleaseKey) {
        signingConfigs {
            create("release") {
                storeFile = file(keystoreFile)
                storePassword = System.getenv("KEYSTORE_PASSWORD")
                keyAlias = System.getenv("KEY_ALIAS")
                keyPassword = System.getenv("KEY_PASSWORD")
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            if (hasReleaseKey) {
                signingConfig = signingConfigs.getByName("release")
            }
        }
        debug {
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
}

dependencies {
    // No external dependencies on purpose: pure Kotlin + Android framework + org.json.
    // WebSocket, VLESS and Trojan are implemented from scratch in this repo
    // (WsTransport.kt, VlessClient.kt, TrojanClient.kt) — zero native binaries.
}
