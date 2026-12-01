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
        versionCode = 1
        versionName = "0.1.0"
    }

    buildTypes {
        release {
            isMinifyEnabled = false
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
