plugins {
    id("com.android.library") version "8.10.1"
    id("org.jetbrains.kotlin.android") version "2.2.10"
}

android {
    namespace = "local.anchorvault.mobile"
    compileSdk = 36
    ndkVersion = project.providers.gradleProperty("anchorAndroidNdkVersion").orNull
        ?: project.providers.environmentVariable("ANCHOR_ANDROID_NDK_VERSION").orNull
        ?: "30.0.16248370"

    defaultConfig {
        minSdk = 28
        targetSdk = 36

        externalNativeBuild {
            cmake {
                arguments += listOf(
                    "-DANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES=ON",
                    "-DANDROID_STL=none",
                )
                val ffiStaticlib = project.providers.gradleProperty("anchorMobileFfiStaticlib").orNull
                    ?: project.providers.environmentVariable("ANCHOR_MOBILE_FFI_STATICLIB").orNull
                if (!ffiStaticlib.isNullOrBlank()) {
                    arguments += "-DANCHOR_MOBILE_FFI_STATICLIB=$ffiStaticlib"
                }
                val ffiTargetDir = project.providers.gradleProperty("anchorMobileFfiTargetDir").orNull
                    ?: project.providers.environmentVariable("ANCHOR_MOBILE_FFI_TARGET_DIR").orNull
                    ?: project.providers.environmentVariable("CARGO_TARGET_DIR").orNull
                if (!ffiTargetDir.isNullOrBlank()) {
                    arguments += "-DANCHOR_MOBILE_FFI_TARGET_DIR=${ffiTargetDir.replace('\\', '/')}"
                }
            }
        }

        ndk {
            abiFilters += listOf("arm64-v8a", "x86_64")
        }
    }

    externalNativeBuild {
        cmake {
            path = file("jni/CMakeLists.txt")
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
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
            // Keep .so files uncompressed so the 16 KB page-aligned segments stay aligned in the APK.
            useLegacyPackaging = false
        }
    }

    testOptions {
        unitTests.isReturnDefaultValues = true
    }

    sourceSets {
        getByName("main") {
            manifest.srcFile("AndroidManifest.xml")
            res.srcDirs("res")
            java.srcDirs("src/main/kotlin")
        }
        getByName("test") {
            java.srcDirs("src/test/kotlin")
        }
    }
}

dependencies {
    // Host JVM unit tests need a real org.json implementation (android.jar stubs throw at runtime).
    testImplementation("org.json:json:20240303")
}
