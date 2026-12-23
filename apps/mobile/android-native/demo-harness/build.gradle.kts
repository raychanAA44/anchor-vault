plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "local.anchorvault.mobile.harness"
    compileSdk = 36
    ndkVersion = project.providers.gradleProperty("anchorAndroidNdkVersion").orNull
        ?: project.providers.environmentVariable("ANCHOR_ANDROID_NDK_VERSION").orNull
        ?: "30.0.16248370"

    defaultConfig {
        applicationId = "local.anchorvault.mobile.harness"
        minSdk = 28
        targetSdk = 36
        versionCode = 1
        versionName = "2.5.0-harness"

        ndk {
            abiFilters += listOf("arm64-v8a", "x86_64")
        }
    }

    buildTypes {
        release {
            // Local verification harness only: signed with the developer debug keystore so
            // Release-mode (non-debuggable, R8-shrunk, stripped .so) APKs install directly on AVD/devices.
            signingConfig = signingConfigs.getByName("debug")
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    packaging {
        jniLibs {
            // Keep .so files uncompressed (STORED) so zipalign -P 16 preserves 16 KiB ELF alignment.
            useLegacyPackaging = false
        }
    }

    sourceSets {
        getByName("main") {
            java.srcDirs("src/main/kotlin")
        }
    }
}

dependencies {
    implementation(project(":"))
}
