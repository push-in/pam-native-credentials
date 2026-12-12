// Appended by `pam-native plugin:harness` to the module it generates: Android's
// org.json is a stub on the JVM, and the module reads user.id with it.
dependencies {
    testImplementation("org.json:json:20260814")
}
