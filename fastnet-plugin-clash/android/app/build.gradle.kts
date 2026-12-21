import java.io.FileInputStream
import java.util.Properties

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

fun fastnetVersionCode(versionName: String): Int {
    val core = versionName.removePrefix("v").substringBefore("-").substringBefore("+")
    val parts = core.split(".")
    fun component(index: Int): Int {
        val raw = parts.getOrElse(index) { "0" }
        return raw.toIntOrNull()
            ?: throw GradleException("Android versionName '$versionName' has invalid component '$raw'")
    }
    return component(0) * 10000 + component(1) * 100 + component(2)
}

android {
    namespace = "io.fastnet.plugin.clash"
    compileSdk = 36

    defaultConfig {
        applicationId = "io.fastnet.plugin.clash"
        minSdk = 24
        targetSdk = 36
        versionName = "0.2.3" // x-release-please-version
        versionCode = fastnetVersionCode(requireNotNull(versionName))
    }

    val keystorePropertiesFile = rootProject.file("keystore.properties")
    val keystoreProperties = Properties()
    if (keystorePropertiesFile.exists()) {
        FileInputStream(keystorePropertiesFile).use { keystoreProperties.load(it) }
    }
    val resolvedStoreFile = System.getenv("FASTNET_ANDROID_KEYSTORE_PATH")
        ?: keystoreProperties.getProperty("storeFile")
    val resolvedStorePassword = System.getenv("FASTNET_ANDROID_KEYSTORE_PASSWORD")
        ?: keystoreProperties.getProperty("password")
    val resolvedKeyAlias = System.getenv("FASTNET_ANDROID_KEY_ALIAS")
        ?: keystoreProperties.getProperty("keyAlias")
    val resolvedKeyPassword = System.getenv("FASTNET_ANDROID_KEY_PASSWORD")
        ?: keystoreProperties.getProperty("keyPassword")
        ?: resolvedStorePassword
    val hasSigningConfig = listOf(
        resolvedStoreFile,
        resolvedStorePassword,
        resolvedKeyAlias,
        resolvedKeyPassword,
    ).all { !it.isNullOrBlank() }

    if (hasSigningConfig) {
        signingConfigs {
            create("release") {
                storeFile = file(resolvedStoreFile!!)
                storePassword = resolvedStorePassword
                keyAlias = resolvedKeyAlias
                keyPassword = resolvedKeyPassword
            }
        }
    }

    buildTypes {
        getByName("debug") {
            isDebuggable = true
            isMinifyEnabled = false
            if (hasSigningConfig) {
                signingConfig = signingConfigs.getByName("release")
            }
        }
        getByName("release") {
            isDebuggable = false
            isMinifyEnabled = false
            if (hasSigningConfig) {
                signingConfig = signingConfigs.getByName("release")
            }
        }
    }

    testOptions {
        unitTests.isReturnDefaultValues = true
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    // Required on AGP 8+ with minSdk >= 23 so PackageManager extracts
    // libfastnet_plugin_clash.so onto disk under applicationInfo.nativeLibraryDir
    // with 0755 executable permissions for out-of-process execution by FastNet.
    packaging {
        jniLibs {
            useLegacyPackaging = true
        }
    }
}

dependencies {
    testImplementation("junit:junit:4.13.2")
}
