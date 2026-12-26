plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.kotlin.compose)
    alias(libs.plugins.ksp)
}

// Set by build_app.sh --release. Without them the release APK is unsigned, never debug-signed:
// Android only installs an update signed with the same key, so a public release must not depend
// on one computer's debug key.
fun signingSetting(name: String): String? = System.getenv(name)?.takeIf { it.isNotBlank() }

val releaseKeystore = signingSetting("RELEASE_KEYSTORE")
val releaseKeystorePassword = signingSetting("RELEASE_KEYSTORE_PASSWORD")
val releaseKeyAlias = signingSetting("RELEASE_KEY_ALIAS")
val releaseKeyPassword = signingSetting("RELEASE_KEY_PASSWORD")

// Null when signing is fully configured or not configured at all.
val releaseSigningError: String? = run {
    val settings = listOf(releaseKeystore, releaseKeystorePassword, releaseKeyAlias, releaseKeyPassword)
    val missing = listOfNotNull(
        "RELEASE_KEYSTORE".takeIf { releaseKeystore == null },
        "RELEASE_KEYSTORE_PASSWORD".takeIf { releaseKeystorePassword == null },
    )
    when {
        settings.all { it == null } -> null
        missing.isNotEmpty() -> "Release signing is partly configured. Missing: ${missing.joinToString()}."
        !rootProject.file(releaseKeystore!!).isFile -> "RELEASE_KEYSTORE is not a file: ${rootProject.file(releaseKeystore)}"
        else -> null
    }
}

// Only stops builds that sign a release, so RELEASE_KEYSTORE can stay set in a shell without
// breaking debug builds.
gradle.taskGraph.whenReady {
    val signsRelease = allTasks.any { it.project == project && it.name in setOf("packageRelease", "signReleaseBundle") }
    if (signsRelease && releaseSigningError != null) throw GradleException(releaseSigningError)
}

android {
    namespace = "io.github.hannescoetzee.wazuhagent"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.wazuh_mobile_client.android"
        minSdk = 26
        targetSdk = 35
        versionCode = 1
        versionName = "1.0.0"
    }

    signingConfigs {
        if (releaseKeystore != null && releaseSigningError == null) {
            create("release") {
                storeFile = rootProject.file(releaseKeystore)
                storePassword = releaseKeystorePassword
                keyAlias = releaseKeyAlias ?: "wazuh-agent"
                keyPassword = releaseKeyPassword ?: releaseKeystorePassword
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            signingConfig = signingConfigs.findByName("release")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        compose = true
        buildConfig = true
        aidl = true
    }
}

base {
    archivesName = "wazuh-agent-${android.defaultConfig.versionName}"
}

kotlin {
    jvmToolchain(17)
}

ksp {
    arg("room.schemaLocation", "$projectDir/schemas")
}

dependencies {
    implementation(project(":protocol"))

    implementation(libs.kotlinx.coroutines.android)
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.lifecycle.runtime.ktx)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(libs.androidx.lifecycle.viewmodel.compose)

    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.ui.tooling.preview)
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.compose.material.icons.core)
    debugImplementation(libs.androidx.compose.ui.tooling)

    implementation(libs.androidx.room.runtime)
    implementation(libs.androidx.room.ktx)
    ksp(libs.androidx.room.compiler)

    implementation(libs.androidx.work.runtime.ktx)
    implementation(libs.androidx.security.crypto)
    implementation(libs.shizuku.api)
    implementation(libs.shizuku.provider)

    testImplementation(libs.junit)
    // The unit-test android.jar stubs org.json and throws. This jar is the real parser.
    testImplementation(libs.json)
}

tasks.withType<Test>().configureEach {
    doFirst {
        val files = classpath.files.toList()
        val stubs = files.filter { it.name == "android.jar" || it.name.startsWith("mockable-android") }
        if (stubs.isNotEmpty()) classpath = project.files(files - stubs.toSet()) + project.files(stubs)
    }
}
