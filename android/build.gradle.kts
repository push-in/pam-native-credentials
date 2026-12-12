plugins {
    id("com.android.library") version "9.2.0"
}

// Mirrors the module the PAM CLI generates from pam-native.plugin.json
// (pushinbr/pam-native 1.55, PluginPlans::buildScript): compileSdk 36, the
// manifest's minSdk and dependencies, and lint with warningsAsErrors.
android {
    namespace = "dev.pam.credentials"
    compileSdk = 36

    defaultConfig {
        minSdk = 26
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    sourceSets {
        getByName("main") {
            kotlin.directories.add("src/main/kotlin")
        }
        getByName("test") {
            kotlin.directories.add("src/test/kotlin")
        }
        getByName("androidTest") {
            kotlin.directories.add("src/androidTest/kotlin")
        }
    }

    lint {
        abortOnError = true
        warningsAsErrors = true
        disable += setOf("AndroidGradlePluginVersion", "GradleDependency")
    }
}

dependencies {
    api(project(":plugin-api"))
    implementation("androidx.credentials:credentials:1.6.0")
    implementation("androidx.credentials:credentials-play-services-auth:1.6.0")
    // The JUnit `pam-native plugin:harness` adds to a plugin's own tests.
    testImplementation("junit:junit:4.13.2")
    // Android's org.json is a stub on the JVM; the module reads user.id with it.
    testImplementation("org.json:json:20260814")
    // The emulator contract (connectedDebugAndroidTest); test APK only, never in the app.
    androidTestImplementation("junit:junit:4.13.2")
    androidTestImplementation("androidx.test:runner:1.7.0")
}

// Keep the core's sources read-only: plugin-api outputs live in this build.
subprojects {
    layout.buildDirectory.set(rootProject.layout.buildDirectory.dir("subprojects/$name"))
}
