// Standalone build for this repository's CI: compiles, lints and unit-tests
// the Android module the way the PAM CLI generates it from
// pam-native.plugin.json. PAM applications never read this file.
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
    }
}

rootProject.name = "pam-native-credentials-android"

// The core's plugin API from the pushinbr/pam-native release Composer resolved
// (its dist ships android/plugin-api); -PpamNativeAndroid points elsewhere.
val pamNativeAndroid = providers.gradleProperty("pamNativeAndroid")
    .orElse(rootDir.resolve("../vendor/pushinbr/pam-native/android").path)
    .get()
include(":plugin-api")
project(":plugin-api").projectDir = file("$pamNativeAndroid/plugin-api")
